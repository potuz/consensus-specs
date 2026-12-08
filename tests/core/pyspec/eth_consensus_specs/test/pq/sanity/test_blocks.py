from eth_consensus_specs.test.context import (
    never_bls,
    spec_configured_state_test,
    spec_state_test,
    with_phases,
)
from eth_consensus_specs.test.helpers.attestations import build_attestation_data
from eth_consensus_specs.test.helpers.attester_slashings import get_valid_attester_slashing
from eth_consensus_specs.test.helpers.block import build_empty_block_for_next_slot
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.helpers.pq.attestations import (
    get_node_operator_attestation,
    next_epoch_with_attestations,
    state_transition_with_attestations,
)
from eth_consensus_specs.test.helpers.pq.reserve import (
    ADDRESS,
    free_places,
    move_to_reserve,
    set_fork_in_past,
)
from eth_consensus_specs.test.helpers.state import next_slots, state_transition_and_sign_block

CAP = 60


@with_phases([PQ])
@spec_configured_state_test(
    {"MAX_ACTIVE_VALIDATORS": CAP, "PQ_FORK_EPOCH": 2}, activate_at_genesis=True
)
@never_bls
def test_reserve_paid_and_refilled_over_epochs(spec, state):
    """
    Blocks with full attestations over several epochs after the fork: the
    reserve is paid every epoch, two validators exit, and the two largest
    registered validators in the reserve fill their seats.
    """
    set_fork_in_past(spec, state)
    inactive = [1, 2, 3, 4]
    for index in inactive:
        move_to_reserve(spec, state, index, registered=index != 4)
    state.validators[3].effective_balance = 40 * spec.EFFECTIVE_BALANCE_INCREMENT
    state.balances[3] = 40 * spec.EFFECTIVE_BALANCE_INCREMENT
    free_places(spec, state, [10, 11])
    # Advance to the start of an epoch for the attestation helper
    spec.process_slots(state, state.slot + spec.SLOTS_PER_EPOCH - state.slot % spec.SLOTS_PER_EPOCH)
    pre_balances = [int(balance) for balance in state.balances]

    yield "pre", state
    blocks = []
    for _ in range(4):
        blocks += next_epoch_with_attestations(
            spec, state, fill_cur_epoch=True, fill_prev_epoch=True
        )
    yield "blocks", blocks
    yield "post", state

    current_epoch = spec.get_current_epoch(state)
    for index in inactive:
        assert int(state.balances[index]) > pre_balances[index]
    # 3 (40 ETH) and then 1 (lower index) fill the two seats; 4 never does
    assert state.validators[3].activation_epoch < spec.FAR_FUTURE_EPOCH
    assert state.validators[1].activation_epoch < spec.FAR_FUTURE_EPOCH
    assert state.validators[2].activation_epoch == spec.FAR_FUTURE_EPOCH
    assert state.validators[4].activation_epoch == spec.FAR_FUTURE_EPOCH
    assert len(spec.get_active_validator_indices(state, current_epoch)) <= CAP


@with_phases([PQ])
@spec_state_test
@never_bls
def test_reserve_full_exit_then_attestations_same_epoch(spec, state):
    """
    A full exit from the reserve, then attestations in later blocks of the
    same epoch: the reserve total, and so the base reward behind the
    proposer reward, stays the same until the epoch ends.
    """
    inactive = [1, 2]
    for index in inactive:
        move_to_reserve(spec, state, index, registered=False)
    spec.process_slots(state, state.slot + spec.SLOTS_PER_EPOCH)
    pre_total = spec.get_total_reserve_balance(state)
    pre_per_increment = spec.get_base_reward_per_increment(state)
    requests = spec.ExecutionRequests(
        withdrawals=spec.WithdrawalRequests(
            data=[
                spec.WithdrawalRequest(
                    source_address=ADDRESS,
                    validator_pubkey=state.validators[1].pubkey,
                    amount=spec.FULL_EXIT_REQUEST_AMOUNT,
                )
            ]
        )
    )

    yield "pre", state
    blocks = []
    # The parent's payload carries the full exit request
    block = build_empty_block_for_next_slot(spec, state)
    bid = block.body.signed_execution_payload_bid.message
    bid.execution_requests_root = spec.hash_tree_root(requests)
    bid.block_hash = spec.Hash32(b"\x42" * 32)
    blocks.append(
        state_transition_with_attestations(
            spec, state, fill_cur_epoch=True, fill_prev_epoch=False, block=block
        )
    )
    # The next block processes it, with attestations
    block = build_empty_block_for_next_slot(spec, state)
    block.body.signed_execution_payload_bid.message.parent_block_hash = (
        state.latest_execution_payload_bid.block_hash
    )
    block.body.parent_execution_requests = requests
    blocks.append(
        state_transition_with_attestations(
            spec, state, fill_cur_epoch=True, fill_prev_epoch=False, block=block
        )
    )
    current_epoch = spec.get_current_epoch(state)
    assert state.validators[1].exit_epoch == current_epoch + 1
    # A later block of the same epoch, with attestations
    blocks.append(
        state_transition_with_attestations(spec, state, fill_cur_epoch=True, fill_prev_epoch=False)
    )
    assert spec.get_current_epoch(state) == current_epoch
    assert spec.is_reserve_validator(state.validators[1], current_epoch)
    assert spec.get_total_reserve_balance(state) == pre_total
    assert spec.get_base_reward_per_increment(state) == pre_per_increment
    yield "blocks", blocks
    yield "post", state


# Attestation signatures of a block
#
# An attestation carries one signature and an attester slashing two. The same
# attestation can be included more than once, so the minimal preset's few
# validators reach the limit.


def run_block_with_attestation_signatures(
    spec, state, attestation_count, with_slashing=False, valid=True
):
    """
    Apply a block with ``attestation_count`` attestations of single validators
    for the slot before it, and an attester slashing if ``with_slashing``.
    """
    next_slots(spec, state, 1)
    data = build_attestation_data(spec, state, state.slot, 0)
    committee = spec.get_beacon_committee(state, data.slot, spec.CommitteeIndex(0))
    attestations = [
        get_node_operator_attestation(spec, state, data, [attester]) for attester in committee
    ]
    block = build_empty_block_for_next_slot(spec, state)
    for index in range(attestation_count):
        block.body.attestations.append(attestations[index % len(attestations)])
    if with_slashing:
        block.body.attester_slashings.append(
            get_valid_attester_slashing(spec, state, signed_1=True, signed_2=True)
        )
    assert len(block.body.attestations) > len(committee)

    yield "pre", state
    signed_block = state_transition_and_sign_block(spec, state, block, expect_fail=not valid)
    yield "blocks", [signed_block]
    yield "post", state if valid else None


@with_phases([PQ])
@spec_state_test
@never_bls
def test_attestation_signatures_at_limit(spec, state):
    """
    A block with exactly ``MAX_ATTESTATION_SIGNATURES_PER_BLOCK`` attestations
    is valid.
    """
    yield from run_block_with_attestation_signatures(
        spec, state, spec.MAX_ATTESTATION_SIGNATURES_PER_BLOCK
    )


@with_phases([PQ])
@spec_state_test
@never_bls
def test_invalid_attestation_signatures_over_limit(spec, state):
    """
    A block with one attestation more than
    ``MAX_ATTESTATION_SIGNATURES_PER_BLOCK`` is invalid.
    """
    yield from run_block_with_attestation_signatures(
        spec, state, spec.MAX_ATTESTATION_SIGNATURES_PER_BLOCK + 1, valid=False
    )


@with_phases([PQ])
@spec_state_test
@never_bls
def test_attestation_signatures_at_limit_with_slashing(spec, state):
    """
    An attester slashing takes the room of two attestations.
    """
    yield from run_block_with_attestation_signatures(
        spec, state, spec.MAX_ATTESTATION_SIGNATURES_PER_BLOCK - 2, with_slashing=True
    )


@with_phases([PQ])
@spec_state_test
@never_bls
def test_invalid_attestation_signatures_over_limit_with_slashing(spec, state):
    """
    A block within the limit by its attestations alone is invalid when its
    attester slashing takes it over.
    """
    yield from run_block_with_attestation_signatures(
        spec,
        state,
        spec.MAX_ATTESTATION_SIGNATURES_PER_BLOCK - 1,
        with_slashing=True,
        valid=False,
    )
