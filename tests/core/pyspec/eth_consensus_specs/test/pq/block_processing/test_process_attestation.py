from eth_consensus_specs.test.context import (
    always_bls,
    spec_state_test,
    with_phases,
)
from eth_consensus_specs.test.helpers.attestations import (
    build_attestation_data,
    process_attestation,
    run_attestation_processing,
)
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.helpers.keys import (
    node_operator_privkey,
    privkeys,
    xmss_pubkeys,
)
from eth_consensus_specs.test.helpers.pq.attestations import get_node_operator_attestation
from eth_consensus_specs.test.helpers.pq.fork import set_node_operator
from eth_consensus_specs.test.helpers.signatures import XMSS_TEST_LEAF_INDEX
from eth_consensus_specs.test.helpers.state import next_slot

# The test key whose XMSS key the other node operator of these tests holds
OTHER_NODE_OPERATOR = 1


def prepare_committee(spec, state):
    """
    Move to the next slot and return the attestation data for it and its
    committee. Attestations for the slot are processed at the slot after.
    """
    next_slot(spec, state)
    data = build_attestation_data(spec, state, state.slot, 0)
    committee = spec.get_beacon_committee(state, data.slot, spec.CommitteeIndex(0))
    assert len(committee) >= 4
    next_slot(spec, state)
    return data, list(committee)


def remove_registration(spec, state, validator_index):
    state.validator_pq_registrations = spec.ValidatorPQRegistrations(
        data=[
            registration
            for registration in state.validator_pq_registrations
            if registration.validator_index != validator_index
        ]
    )


@with_phases([PQ])
@spec_state_test
@always_bls
def test_node_operator_attests_for_committee(spec, state):
    """
    A node operator that controls every member of the committee casts their
    votes with one attestation, which carries one signature.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(spec, state, data, committee)
    indexed_attestation = spec.get_indexed_attestation(state, attestation)
    assert list(indexed_attestation.attesting_indices) == sorted(committee)
    assert indexed_attestation.signature == attestation.signature

    yield from run_attestation_processing(spec, state, attestation)

    for index in committee:
        assert state.current_epoch_participation[index] != 0


@with_phases([PQ])
@spec_state_test
@always_bls
def test_node_operator_attests_for_some_of_its_validators(spec, state):
    """
    An attestation that marks only some of the validators of a node operator
    in the committee is valid, and credits only those.
    """
    data, committee = prepare_committee(spec, state)
    attesters = committee[1:3]
    attestation = get_node_operator_attestation(spec, state, data, attesters)

    yield from run_attestation_processing(spec, state, attestation)

    for index in committee:
        assert (state.current_epoch_participation[index] != 0) == (index in attesters)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_node_operators_attest_separately(spec, state):
    """
    Two node operators with validators in the committee each cast an
    attestation for their own, with their own key.
    """
    data, committee = prepare_committee(spec, state)
    others = committee[:2]
    set_node_operator(spec, state, others, xmss_pubkeys[OTHER_NODE_OPERATOR])
    first = get_node_operator_attestation(spec, state, data, committee[2:])
    second = get_node_operator_attestation(spec, state, data, others)
    assert first.signature != second.signature
    process_attestation(spec, state, first)
    for index in committee:
        assert (state.current_epoch_participation[index] != 0) == (index not in others)

    yield from run_attestation_processing(spec, state, second)

    for index in committee:
        assert state.current_epoch_participation[index] != 0


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_attesters_of_two_node_operators(spec, state):
    """
    An attestation that marks validators of two node operators is invalid,
    though one of them signed it for all the validators that it marks.
    """
    data, committee = prepare_committee(spec, state)
    set_node_operator(spec, state, committee[:1], xmss_pubkeys[OTHER_NODE_OPERATOR])
    attestation = get_node_operator_attestation(
        spec, state, data, committee, xmss_privkey=node_operator_privkey
    )

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_attester_of_other_node_operator_with_lowest_index(spec, state):
    """
    The validators that an attestation marks are checked against the node
    operator of the one with the lowest index, whichever signed.
    """
    data, committee = prepare_committee(spec, state)
    lowest = min(committee)
    set_node_operator(spec, state, [lowest], xmss_pubkeys[OTHER_NODE_OPERATOR])
    attestation = get_node_operator_attestation(
        spec, state, data, committee, xmss_privkey=privkeys[OTHER_NODE_OPERATOR]
    )

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_signature_of_other_node_operator(spec, state):
    """
    An attestation signed by a node operator that does not control the
    validators that it marks is invalid.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(
        spec, state, data, committee, xmss_privkey=privkeys[OTHER_NODE_OPERATOR]
    )

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_signature_for_fewer_validators(spec, state):
    """
    The signature covers the indices of the validators that the node operator
    attests for, so it does not count for another validator under its
    control.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(
        spec, state, data, committee, signed_indices=committee[1:]
    )

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_signature_for_more_validators(spec, state):
    """
    A signature for more validators than the attestation marks is invalid, so
    nobody can leave out a validator that the node operator attested for.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(
        spec, state, data, committee[1:], signed_indices=committee
    )

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_signature_of_data_alone(spec, state):
    """
    A signature of the attestation data alone, which names no validator, is
    invalid.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(spec, state, data, committee, signed=False)
    domain = spec.get_domain(state, spec.DOMAIN_BEACON_ATTESTER, data.target.epoch)
    signing_root = spec.compute_signing_root(data, domain)
    attestation.signature = spec.xmss_sign(
        node_operator_privkey, XMSS_TEST_LEAF_INDEX, signing_root
    )

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_signature_at_leaf_zero(spec, state):
    """
    A signature at leaf 0, where a node operator's key signed the proofs of
    possession of its validators' registrations, is invalid.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(spec, state, data, committee, signed=False)
    attestation.signature = spec.get_attestation_signature(
        state, data, committee, node_operator_privkey, 0
    )

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_unregistered_attester(spec, state):
    """
    A validator whose registration is gone is under the control of no node
    operator, so an attestation that marks it is invalid.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(spec, state, data, committee)
    remove_registration(spec, state, committee[1])
    assert spec.get_validator_xmss_pubkey(state, committee[1]) == spec.XMSSPubkey()

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_second_committee(spec, state):
    """
    A slot has a single committee, so an attestation for another committee is
    invalid.
    """
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(spec, state, data, committee)
    attestation.committee_bits[0] = False
    attestation.committee_bits[1] = True

    yield from run_attestation_processing(spec, state, attestation, valid=False)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_registrations_out_of_index_order(spec, state):
    """
    A validator's node operator is found by its index in the registrations, not
    by its position in the list.
    """
    state.validator_pq_registrations = spec.ValidatorPQRegistrations(
        data=list(reversed(list(state.validator_pq_registrations)))
    )
    data, committee = prepare_committee(spec, state)
    attestation = get_node_operator_attestation(spec, state, data, committee)

    yield from run_attestation_processing(spec, state, attestation)
