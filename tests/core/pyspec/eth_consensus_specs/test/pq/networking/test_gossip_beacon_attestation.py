from eth_consensus_specs.test.context import (
    always_bls,
    spec_state_test,
    with_phases,
)
from eth_consensus_specs.test.helpers.attestations import build_attestation_data
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.helpers.fork_choice import (
    get_genesis_forkchoice_store_and_block,
)
from eth_consensus_specs.test.helpers.gossip import (
    get_filename,
    get_seen,
    run_validate_gossip,
    wrap_genesis_block,
)
from eth_consensus_specs.test.helpers.keys import node_operator_privkey, xmss_pubkeys
from eth_consensus_specs.test.helpers.pq.attestations import (
    get_node_operator_attestation,
    get_node_operator_attestations,
)
from eth_consensus_specs.test.helpers.pq.fork import set_node_operator
from eth_consensus_specs.test.helpers.state import next_slot

# The test key whose XMSS key the other node operator of these tests holds
OTHER_NODE_OPERATOR = 1


def prepare_node_operators(spec, state):
    """
    Put the first two members of the committee of the next slot under the
    control of another node operator, and move to that slot. Return the anchor
    state, the store, the anchor block, the attestation data for the slot, its
    committee and the two members.
    """
    committee = list(spec.get_beacon_committee(state, state.slot + 1, spec.CommitteeIndex(0)))
    assert len(committee) >= 4
    others = committee[:2]
    set_node_operator(spec, state, others, xmss_pubkeys[OTHER_NODE_OPERATOR])
    anchor_state = state.copy()
    store, anchor_block = get_genesis_forkchoice_store_and_block(spec, state)
    signed_anchor = wrap_genesis_block(spec, anchor_block)
    next_slot(spec, state)
    data = build_attestation_data(
        spec, state, state.slot, 0, beacon_block_root=anchor_block.hash_tree_root()
    )
    return anchor_state, store, signed_anchor, data, committee, others


def run_beacon_attestation_gossip(spec, state, store, signed_anchor, anchor_state, cases):
    """
    Validate the attestation of each of ``cases``, which hold an attestation,
    the expected result and the expected reason, in order and with the same
    ``Seen``.
    """
    yield "topic", "meta", "beacon_attestation"
    yield "state", anchor_state
    yield get_filename(signed_anchor), signed_anchor
    yield "blocks", "meta", [{"block": get_filename(signed_anchor)}]

    seen = get_seen(spec)
    messages = []
    current_time_ms = spec.compute_time_at_slot_ms(store.genesis_time_ms, state.slot) + 500
    for attestation, expected, expected_reason in cases:
        yield get_filename(attestation), attestation

        committees_per_slot = spec.get_committee_count_per_slot(
            state, attestation.data.target.epoch
        )
        subnet_id = spec.compute_subnet_for_attestation(
            committees_per_slot, attestation.data.slot, spec.CommitteeIndex(0)
        )
        current_time_ms += 100
        result, reason = run_validate_gossip(
            spec,
            seen=seen,
            store=store,
            attestation=attestation,
            current_time_ms=current_time_ms,
            subnet_id=subnet_id,
            block_payload_statuses={},
        )
        assert result == expected
        assert reason == expected_reason
        message = {
            "subnet_id": int(subnet_id),
            "current_time_ms": int(current_time_ms),
            "message": get_filename(attestation),
            "expected": expected,
        }
        if reason is not None:
            message["reason"] = reason
        messages.append(message)

    yield "messages", "meta", messages


@with_phases([PQ])
@spec_state_test
@always_bls
def test_gossip_beacon_attestation__valid_one_for_each_node_operator(spec, state):
    """
    The attestation of each node operator with validators in the committee of
    a slot is valid, and a second attestation of a node operator for the slot
    is ignored, whichever validators it marks.
    """
    anchor_state, store, signed_anchor, data, committee, others = prepare_node_operators(
        spec, state
    )
    first, second = get_node_operator_attestations(spec, state, data)
    assert spec.get_attesting_indices(state, first) == set(others)
    assert spec.get_attesting_indices(state, second) == set(committee[2:])
    other_vote = data.copy()
    other_vote.target.root = spec.Root(b"\x01" * 32)
    repeat = get_node_operator_attestation(spec, state, data, others[:1])
    second_vote = get_node_operator_attestation(spec, state, other_vote, committee[2:])
    reason = "already seen attestation for this slot and node operator"

    yield from run_beacon_attestation_gossip(
        spec,
        state,
        store,
        signed_anchor,
        anchor_state,
        [
            (first, "valid", None),
            (second, "valid", None),
            (first, "ignore", reason),
            (repeat, "ignore", reason),
            (second_vote, "ignore", reason),
        ],
    )


@with_phases([PQ])
@spec_state_test
@always_bls
def test_gossip_beacon_attestation__reject_attesters_of_two_node_operators(spec, state):
    """
    An attestation that marks validators of two node operators is rejected,
    and does not keep out the attestation of either of them.
    """
    anchor_state, store, signed_anchor, data, committee, _ = prepare_node_operators(spec, state)
    attestation = get_node_operator_attestation(
        spec, state, data, committee, xmss_privkey=node_operator_privkey
    )
    first, second = get_node_operator_attestations(spec, state, data)

    yield from run_beacon_attestation_gossip(
        spec,
        state,
        store,
        signed_anchor,
        anchor_state,
        [
            (attestation, "reject", "invalid attestation signature"),
            (first, "valid", None),
            (second, "valid", None),
        ],
    )


@with_phases([PQ])
@spec_state_test
@always_bls
def test_gossip_beacon_attestation__reject_signature_for_other_validators(spec, state):
    """
    An attestation whose signature covers other validators than those it
    marks is rejected.
    """
    anchor_state, store, signed_anchor, data, committee, _ = prepare_node_operators(spec, state)
    attestation = get_node_operator_attestation(
        spec, state, data, committee[2:], signed_indices=committee[3:]
    )

    yield from run_beacon_attestation_gossip(
        spec,
        state,
        store,
        signed_anchor,
        anchor_state,
        [(attestation, "reject", "invalid attestation signature")],
    )


@with_phases([PQ])
@spec_state_test
def test_gossip_beacon_attestation__reject_aggregation_bits_length(spec, state):
    """
    An attestation whose aggregation bits do not have one bit for each member
    of the committee is rejected.
    """
    anchor_state, store, signed_anchor, data, _, others = prepare_node_operators(spec, state)
    attestation = get_node_operator_attestation(spec, state, data, others)
    attestation.aggregation_bits = spec.AggregationBits(
        data=list(attestation.aggregation_bits) + [False]
    )

    yield from run_beacon_attestation_gossip(
        spec,
        state,
        store,
        signed_anchor,
        anchor_state,
        [(attestation, "reject", "aggregation bits length does not match committee size")],
    )


@with_phases([PQ])
@spec_state_test
def test_gossip_beacon_attestation__reject_no_attesters(spec, state):
    """
    An attestation that marks no validator is rejected.
    """
    anchor_state, store, signed_anchor, data, committee, others = prepare_node_operators(
        spec, state
    )
    attestation = get_node_operator_attestation(spec, state, data, others)
    attestation.aggregation_bits = spec.AggregationBits(data=[False] * len(committee))

    yield from run_beacon_attestation_gossip(
        spec,
        state,
        store,
        signed_anchor,
        anchor_state,
        [(attestation, "reject", "attestation has no attesters")],
    )
