from contextlib import contextmanager

from eth_consensus_specs.test.context import (
    always_bls,
    never_bls,
    spec_state_test,
    with_phases,
)
from eth_consensus_specs.test.helpers.attestations import (
    build_attestation_data,
    process_attestation,
)
from eth_consensus_specs.test.helpers.block import build_empty_block_for_next_slot
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.helpers.keys import privkeys, xmss_pubkeys
from eth_consensus_specs.test.helpers.pq.attestations import (
    get_node_operator_attestation,
    get_node_operator_attestations,
)
from eth_consensus_specs.test.helpers.pq.fork import set_node_operator
from eth_consensus_specs.test.helpers.state import next_slot, state_transition_and_sign_block


@contextmanager
def signature_limit(spec, max_signatures):
    """
    Lower the per-block limit that ``compute_block_attestations`` reads, so
    that the minimal preset's few validators can reach it.
    """
    saved = spec.MAX_ATTESTATION_SIGNATURES_PER_BLOCK
    spec.MAX_ATTESTATION_SIGNATURES_PER_BLOCK = max_signatures
    try:
        yield
    finally:
        spec.MAX_ATTESTATION_SIGNATURES_PER_BLOCK = saved


def prepare_node_operators(spec, state):
    """
    Move to the next slot and put each of the first three members of its
    committee under the control of a node operator of its own. Return the
    attestation data for the slot, the committee and the three members.
    """
    next_slot(spec, state)
    data = build_attestation_data(spec, state, state.slot, 0)
    committee = list(spec.get_beacon_committee(state, data.slot, spec.CommitteeIndex(0)))
    assert len(committee) >= 5
    for key_index, member in enumerate(committee[:3], start=1):
        set_node_operator(spec, state, [member], xmss_pubkeys[key_index])
    return data, committee, committee[:3]


@with_phases([PQ])
@spec_state_test
@never_bls
def test_block_attestations_of_node_operators(spec, state):
    """
    The attestations of the node operators for a slot are included as they
    are, one for each node operator, in the order given. They are valid in a
    block, which credits every attester.
    """
    data, committee, members = prepare_node_operators(spec, state)
    attestations = get_node_operator_attestations(spec, state, data)
    assert len(attestations) == 4
    for attestation, member in zip(attestations, members, strict=False):
        assert spec.get_attesting_indices(state, attestation) == {member}
    assert spec.get_attesting_indices(state, attestations[3]) == set(committee[3:])

    block_attestations = spec.compute_block_attestations(state, attestations[::-1])
    assert block_attestations == attestations[::-1]

    block = build_empty_block_for_next_slot(spec, state)
    block.body.attestations = spec.Attestations(data=block_attestations)
    state_transition_and_sign_block(spec, state, block)

    for index in committee:
        assert state.current_epoch_participation[index] != 0


@with_phases([PQ])
@spec_state_test
@never_bls
def test_block_attestations_stop_at_limit(spec, state):
    """
    Attestations beyond the signature limit are left out, one that adds no
    attester for its data takes no room, and no attestations make none.
    """
    data, committee, _ = prepare_node_operators(spec, state)
    attestations = get_node_operator_attestations(spec, state, data)
    other_data = data.copy()
    other_data.beacon_block_root = spec.Root(b"\x01" * 32)
    other = get_node_operator_attestations(spec, state, other_data)
    # Marks validators that the last attestation marks, for the same data
    repeat = get_node_operator_attestation(spec, state, data, committee[3:4])

    with signature_limit(spec, 3):
        block_attestations = spec.compute_block_attestations(
            state, attestations[3:] + [repeat] + other[:1] + attestations[:3]
        )
    assert block_attestations == attestations[3:] + other[:1] + attestations[:1]

    # The same validators for other data add attesters for that data
    block_attestations = spec.compute_block_attestations(state, attestations[3:] + other[3:])
    assert block_attestations == attestations[3:] + other[3:]

    # A subset before the attestation that holds it adds attesters, and so
    # does the attestation after it
    block_attestations = spec.compute_block_attestations(state, [repeat] + attestations[3:])
    assert block_attestations == [repeat] + attestations[3:]

    assert spec.compute_block_attestations(state, []) == []


@with_phases([PQ])
@spec_state_test
@never_bls
def test_block_attestations_skip_invalid_in_state(spec, state):
    """
    An attestation that is not for the committee of its slot, whose bits do
    not match the committee, or that marks validators of two node operators,
    is skipped: it takes no room and does not keep out the valid attestations
    that follow.
    """
    data, _, members = prepare_node_operators(spec, state)
    attestations = get_node_operator_attestations(spec, state, data)
    other_committee = attestations[3].copy()
    other_committee.committee_bits[0] = False
    other_committee.committee_bits[1] = True
    no_committee = attestations[3].copy()
    no_committee.committee_bits[0] = False
    short_bits = attestations[3].copy()
    short_bits.aggregation_bits = spec.AggregationBits(data=list(short_bits.aggregation_bits)[:-1])
    two_node_operators = get_node_operator_attestation(spec, state, data, members[:2], signed=False)

    with signature_limit(spec, 2):
        block_attestations = spec.compute_block_attestations(
            state,
            [other_committee, no_committee, short_bits, two_node_operators] + attestations,
        )

    assert block_attestations == attestations[:2]


@with_phases([PQ])
@spec_state_test
@always_bls
def test_block_attestations_skip_signature_of_other_key(spec, state):
    """
    An attestation whose signature does not verify against the public key of
    its node operator in the state, as when another branch gave its validators
    another node operator, is skipped and takes no room. The others are valid.
    """
    data, committee, members = prepare_node_operators(spec, state)
    attestations = get_node_operator_attestations(spec, state, data)
    other_key = get_node_operator_attestation(
        spec, state, data, members[:1], xmss_privkey=privkeys[2]
    )

    with signature_limit(spec, 2):
        block_attestations = spec.compute_block_attestations(state, [other_key] + attestations)

    assert block_attestations == attestations[:2]

    next_slot(spec, state)
    for attestation in block_attestations:
        process_attestation(spec, state, attestation)
    for index in committee:
        assert (state.current_epoch_participation[index] != 0) == (index in members[:2])
