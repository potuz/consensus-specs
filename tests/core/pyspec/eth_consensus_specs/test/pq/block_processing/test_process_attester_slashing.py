from eth_consensus_specs.test.context import (
    always_bls,
    expect_assertion_error,
    spec_state_test,
    with_phases,
)
from eth_consensus_specs.test.helpers.attestations import build_attestation_data
from eth_consensus_specs.test.helpers.constants import PQ
from eth_consensus_specs.test.helpers.keys import (
    privkeys,
    xmss_privkey_of_xmss_pubkey,
    xmss_pubkeys,
)
from eth_consensus_specs.test.helpers.pq.fork import set_node_operator
from eth_consensus_specs.test.helpers.signatures import XMSS_TEST_LEAF_INDEX
from eth_consensus_specs.test.helpers.state import next_slot

# The test key whose XMSS key the other node operator of these tests holds
OTHER_NODE_OPERATOR = 1


def prepare_votes(spec, state):
    """
    Return the attestation data of the last two slots and their committees.
    The votes are for the same target epoch, so that one validator casting
    both is a double vote.
    """
    next_slot(spec, state)
    data_1 = build_attestation_data(spec, state, state.slot, 0)
    committee_1 = list(spec.get_beacon_committee(state, data_1.slot, spec.CommitteeIndex(0)))
    next_slot(spec, state)
    data_2 = build_attestation_data(spec, state, state.slot, 0)
    committee_2 = list(spec.get_beacon_committee(state, data_2.slot, spec.CommitteeIndex(0)))
    assert data_1.target.epoch == data_2.target.epoch
    assert spec.is_slashable_attestation_data(data_1, data_2)
    assert set(committee_1).isdisjoint(committee_2)
    return data_1, committee_1, data_2, committee_2


def get_indexed_attestation(spec, state, data, indices, xmss_privkey=None, signed_indices=None):
    """
    The indexed attestation of the validators at ``indices`` for ``data``. It
    is signed with ``xmss_privkey``, by default the key of the node operator of
    the first of them, over ``signed_indices``, by default ``indices``.
    """
    if xmss_privkey is None:
        pubkey = spec.get_validator_xmss_pubkey(state, min(indices))
        xmss_privkey = xmss_privkey_of_xmss_pubkey[bytes(pubkey)]
    if signed_indices is None:
        signed_indices = indices
    return spec.IndexedAttestation(
        attesting_indices=spec.AttestingIndices(data=sorted(indices)),
        data=data,
        signature=spec.get_attestation_signature(
            state, data, signed_indices, xmss_privkey, XMSS_TEST_LEAF_INDEX
        ),
    )


def run_attester_slashing_processing(spec, state, attester_slashing, slashed_indices=None):
    """
    Run ``process_attester_slashing``, yielding:
      - pre-state ('pre')
      - attester_slashing ('attester_slashing')
      - post-state ('post').
    If ``slashed_indices`` is ``None``, run expecting ``AssertionError``.
    Otherwise expect exactly those validators to be slashed.
    """
    yield "pre", state
    yield "attester_slashing", attester_slashing

    if slashed_indices is None:
        expect_assertion_error(lambda: spec.process_attester_slashing(state, attester_slashing))
        yield "post", None
        return

    spec.process_attester_slashing(state, attester_slashing)

    yield "post", state

    for index, validator in enumerate(state.validators):
        assert bool(validator.slashed) == (index in slashed_indices)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_node_operator_double_vote(spec, state):
    """
    A node operator that signs two votes of an epoch for the same validators
    gets all of them slashed, with its two signatures as the evidence.
    """
    data_1, committee, _, _ = prepare_votes(spec, state)
    data_2 = data_1.copy()
    data_2.beacon_block_root = spec.Root(b"\x01" * 32)
    attester_slashing = spec.AttesterSlashing(
        attestation_1=get_indexed_attestation(spec, state, data_1, committee),
        attestation_2=get_indexed_attestation(spec, state, data_2, committee),
    )

    yield from run_attester_slashing_processing(spec, state, attester_slashing, committee)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_node_operator_double_vote_for_some_validators(spec, state):
    """
    Only the validators that both of the node operator's signatures name are
    slashed.
    """
    data_1, committee, _, _ = prepare_votes(spec, state)
    data_2 = data_1.copy()
    data_2.beacon_block_root = spec.Root(b"\x01" * 32)
    attester_slashing = spec.AttesterSlashing(
        attestation_1=get_indexed_attestation(spec, state, data_1, committee[:3]),
        attestation_2=get_indexed_attestation(spec, state, data_2, committee[2:]),
    )

    yield from run_attester_slashing_processing(spec, state, attester_slashing, committee[2:3])


@with_phases([PQ])
@spec_state_test
@always_bls
def test_node_operator_double_vote_after_exit(spec, state):
    """
    A validator stays under the control of its node operator after its exit
    is initiated, so the evidence of its double vote stays valid.
    """
    data_1, committee, _, _ = prepare_votes(spec, state)
    data_2 = data_1.copy()
    data_2.beacon_block_root = spec.Root(b"\x01" * 32)
    spec.initiate_validator_exit(state, committee[0])
    attester_slashing = spec.AttesterSlashing(
        attestation_1=get_indexed_attestation(spec, state, data_1, committee[:1]),
        attestation_2=get_indexed_attestation(spec, state, data_2, committee[:1]),
    )

    yield from run_attester_slashing_processing(spec, state, attester_slashing, committee[:1])


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_votes_for_different_validators(spec, state):
    """
    A node operator attests at two slots of an epoch, for its validators in
    the committee of each. Its two signatures name different validators, so
    they are evidence of no double vote.
    """
    data_1, committee_1, data_2, committee_2 = prepare_votes(spec, state)
    attester_slashing = spec.AttesterSlashing(
        attestation_1=get_indexed_attestation(spec, state, data_1, committee_1),
        attestation_2=get_indexed_attestation(spec, state, data_2, committee_2),
    )

    yield from run_attester_slashing_processing(spec, state, attester_slashing)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_vote_attributed_to_other_validators(spec, state):
    """
    The signature of a node operator for its validators at one slot cannot be
    attributed to its validators at another slot, to get them slashed with
    its signature for them there.
    """
    data_1, committee_1, data_2, committee_2 = prepare_votes(spec, state)
    attester_slashing = spec.AttesterSlashing(
        attestation_1=get_indexed_attestation(
            spec, state, data_1, committee_1 + committee_2, signed_indices=committee_1
        ),
        attestation_2=get_indexed_attestation(spec, state, data_2, committee_2),
    )

    yield from run_attester_slashing_processing(spec, state, attester_slashing)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_double_vote_of_two_node_operators(spec, state):
    """
    Evidence that names validators of two node operators is invalid, though
    one of them signed it.
    """
    data_1, committee, _, _ = prepare_votes(spec, state)
    data_2 = data_1.copy()
    data_2.beacon_block_root = spec.Root(b"\x01" * 32)
    other = max(committee)
    set_node_operator(spec, state, [other], xmss_pubkeys[OTHER_NODE_OPERATOR])
    attester_slashing = spec.AttesterSlashing(
        attestation_1=get_indexed_attestation(spec, state, data_1, committee),
        attestation_2=get_indexed_attestation(spec, state, data_2, committee),
    )

    yield from run_attester_slashing_processing(spec, state, attester_slashing)


@with_phases([PQ])
@spec_state_test
@always_bls
def test_invalid_double_vote_signed_by_other_node_operator(spec, state):
    """
    A node operator cannot get the validators of another slashed with its own
    signatures.
    """
    data_1, committee, _, _ = prepare_votes(spec, state)
    data_2 = data_1.copy()
    data_2.beacon_block_root = spec.Root(b"\x01" * 32)
    other_privkey = privkeys[OTHER_NODE_OPERATOR]
    attester_slashing = spec.AttesterSlashing(
        attestation_1=get_indexed_attestation(spec, state, data_1, committee, other_privkey),
        attestation_2=get_indexed_attestation(spec, state, data_2, committee, other_privkey),
    )

    yield from run_attester_slashing_processing(spec, state, attester_slashing)
