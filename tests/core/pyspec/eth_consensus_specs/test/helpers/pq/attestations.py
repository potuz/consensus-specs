from eth_consensus_specs.test.helpers.attestations import build_attestation_data
from eth_consensus_specs.test.helpers.block import build_empty_block_for_next_slot
from eth_consensus_specs.test.helpers.keys import xmss_privkey_of_xmss_pubkey
from eth_consensus_specs.test.helpers.signatures import XMSS_TEST_LEAF_INDEX
from eth_consensus_specs.test.helpers.state import state_transition_and_sign_block


def get_node_operator_attestation(
    spec, state, data, attesters, xmss_privkey=None, signed_indices=None, signed=True
):
    """
    The attestation for ``data`` that marks ``attesters``, members of the
    committee of its slot. It is signed with ``xmss_privkey``, by default the
    key of the node operator of the first attester, over ``signed_indices``,
    by default ``attesters``.
    """
    committee = spec.get_beacon_committee(state, data.slot, spec.CommitteeIndex(0))
    assert all(attester in committee for attester in attesters)
    attestation = spec.Attestation(
        aggregation_bits=spec.AggregationBits(data=[index in attesters for index in committee]),
        data=data,
        committee_bits=spec.CommitteeBits(
            data=[index == 0 for index in range(spec.MAX_COMMITTEES_PER_SLOT)]
        ),
    )
    if signed:
        if xmss_privkey is None:
            pubkey = spec.get_validator_xmss_pubkey(state, min(attesters))
            xmss_privkey = xmss_privkey_of_xmss_pubkey[bytes(pubkey)]
        if signed_indices is None:
            signed_indices = attesters
        attestation.signature = spec.get_attestation_signature(
            state, data, signed_indices, xmss_privkey, XMSS_TEST_LEAF_INDEX
        )
    return attestation


def get_node_operator_attestations(spec, state, data, participants=None, signed=True):
    """
    The attestation of each node operator for ``data``, which marks the
    validators under its control in the committee of the slot, or those of them
    in ``participants`` if given. They are in the order in which the committee
    first holds a validator of each node operator.
    """
    committee = spec.get_beacon_committee(state, data.slot, spec.CommitteeIndex(0))
    attesters_of_node_operator = {}
    for index in committee:
        if participants is not None and index not in participants:
            continue
        pubkey = bytes(spec.get_validator_xmss_pubkey(state, index))
        attesters_of_node_operator.setdefault(pubkey, []).append(index)
    return [
        get_node_operator_attestation(spec, state, data, attesters, signed=signed)
        for attesters in attesters_of_node_operator.values()
    ]


def get_block_attestations_at_slot(spec, state, slot):
    """
    The attestations that a proposer includes, with
    ``compute_block_attestations``, from those of the node operators for
    ``slot``.
    """
    data = build_attestation_data(spec, state, slot, 0)
    attestations = get_node_operator_attestations(spec, state, data)
    return spec.compute_block_attestations(state, attestations)


def state_transition_with_attestations(spec, state, fill_cur_epoch, fill_prev_epoch, block=None):
    """
    Apply ``block``, or an empty block for the next slot, with the attestations
    of every node operator for the slot one epoch back and/or for the last
    slot, as ``state_transition_with_full_block`` does before PQ.
    """
    if block is None:
        block = build_empty_block_for_next_slot(spec, state)
    slots = []
    if fill_cur_epoch and state.slot >= spec.MIN_ATTESTATION_INCLUSION_DELAY:
        slot = state.slot - spec.MIN_ATTESTATION_INCLUSION_DELAY + 1
        if slot >= spec.compute_start_slot_at_epoch(spec.get_current_epoch(state)):
            slots.append(slot)
    if fill_prev_epoch and state.slot >= spec.SLOTS_PER_EPOCH:
        slots.append(state.slot - spec.SLOTS_PER_EPOCH + 1)
    for slot in slots:
        for attestation in get_block_attestations_at_slot(spec, state, slot):
            block.body.attestations.append(attestation)
    return state_transition_and_sign_block(spec, state, block)


def next_epoch_with_attestations(spec, state, fill_cur_epoch, fill_prev_epoch):
    """
    Apply a block with attestations in every slot of the next epoch, and return
    the blocks.
    """
    assert state.slot % spec.SLOTS_PER_EPOCH == 0
    return [
        state_transition_with_attestations(spec, state, fill_cur_epoch, fill_prev_epoch)
        for _ in range(spec.SLOTS_PER_EPOCH)
    ]
