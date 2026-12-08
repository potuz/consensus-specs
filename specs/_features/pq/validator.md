# PQ -- Honest Validator

*Note*: This document is a work-in-progress for researchers and implementers.

<!-- mdformat-toc start --slug=github --no-anchors --maxlevel=6 --minlevel=2 -->

- [Introduction](#introduction)
- [Constants](#constants)
  - [Misc](#misc)
- [Becoming a validator](#becoming-a-validator)
  - [Initialization](#initialization)
    - [VRF tree](#vrf-tree)
      - [New `compute_vrf_secret`](#new-compute_vrf_secret)
      - [New `compute_vrf_node`](#new-compute_vrf_node)
      - [New `compute_vrf_root`](#new-compute_vrf_root)
      - [New `compute_vrf_proof`](#new-compute_vrf_proof)
    - [XMSS public key](#xmss-public-key)
- [Validator assignments](#validator-assignments)
- [Depositing after the upgrade](#depositing-after-the-upgrade)
- [Beacon chain responsibilities](#beacon-chain-responsibilities)
  - [Block and sidecar proposal](#block-and-sidecar-proposal)
    - [Broadcasting `SignedProposerPreferences`](#broadcasting-signedproposerpreferences)
    - [Constructing the `BeaconBlockBody`](#constructing-the-beaconblockbody)
      - [Randao reveal](#randao-reveal)
      - [Attestations](#attestations)
      - [Voluntary exits](#voluntary-exits)
      - [Sync committee](#sync-committee)
      - [BLS to execution changes](#bls-to-execution-changes)
      - [Payload attestations](#payload-attestations)
      - [Execution requests](#execution-requests)
    - [Packaging into a `SignedBeaconBlock`](#packaging-into-a-signedbeaconblock)
      - [State root](#state-root)
      - [Signature](#signature)
  - [Attesting](#attesting)
    - [Construct attestation](#construct-attestation)
      - [Aggregation bits](#aggregation-bits)
      - [Signature](#signature-1)
    - [Broadcast attestation](#broadcast-attestation)
  - [Attestation aggregation](#attestation-aggregation)
  - [Sync committees](#sync-committees)
  - [Payload timeliness attestation](#payload-timeliness-attestation)
    - [Constructing the `PayloadAttestationMessage`](#constructing-the-payloadattestationmessage)
- [Protection best practices](#protection-best-practices)

<!-- mdformat-toc end -->

## Introduction

This document represents the changes to be made in the code of an "honest
validator" to implement PQ.

A validator signs with the XMSS key it registered in Heze, or that its deposit
named if it entered after the upgrade, and reveals the VRF proofs of the VRF
root registered with it. There is no aggregation and there are no sync
committees, so a validator has no aggregation or sync committee duties.

The holder of an XMSS key is a node operator. It performs the duties of every
validator that registered its public key, the validators under its control, and
it attests for all of them that are in the committee of a slot with one
attestation.

## Constants

### Misc

*[New in PQ]*

| Name                | Value           |
| ------------------- | --------------- |
| `VRF_SECRET_DOMAIN` | `b"VRF_SECRET"` |

## Becoming a validator

### Initialization

#### VRF tree

*[New in PQ]*

A validator's VRF seed, `vrf_seed`, is a secret 32-byte value from which its VRF
tree is derived. It must be securely generated and kept secret, since anyone who
learns it can compute the validator's future RANDAO reveals.

The VRF seed is independent of the validator's XMSS private key. A validator's
VRF root cannot be changed, so the validator must keep its VRF seed for as long
as it validates and take it along when it moves to another client. A tree
derived from any other seed has a different root, so its proofs fail
verification and the validator's blocks are invalid.

The VRF tree is a Merkle tree of depth `VRF_TREE_DEPTH`, hashed with
`keccak256`, with one leaf for each slot. The leaf at index `slot` commits to
the validator's secret for the slot, `compute_vrf_secret(vrf_seed, slot)`. A
validator's VRF root is the root of its VRF tree, `compute_vrf_root(vrf_seed)`.
Its VRF proof for a slot, `compute_vrf_proof(vrf_seed, slot)`, is the secret for
the slot followed by the leaf's Merkle branch. It reveals the proof as its
RANDAO reveal when it proposes. The branch holds only commitments, so it reveals
no other secret. The tree is fixed in advance, so a validator cannot grind its
proofs, and nobody can predict them before they are revealed.

##### New `compute_vrf_secret`

*[New in PQ]*

```python
def compute_vrf_secret(vrf_seed: Bytes32, index: Uint64) -> Bytes32:
    """
    Return the secret for ``index`` of the VRF tree derived from ``vrf_seed``.
    """
    return keccak256(VRF_SECRET_DOMAIN + vrf_seed + uint_to_bytes(index))
```

##### New `compute_vrf_node`

*[New in PQ]*

```python
def compute_vrf_node(vrf_seed: Bytes32, height: Uint64, index: Uint64) -> Bytes32:
    """
    Return the node at ``index`` among the nodes ``height`` levels above the
    leaves of the VRF tree derived from ``vrf_seed``.
    """
    if height == 0:
        return compute_vrf_leaf(compute_vrf_secret(vrf_seed, index), index)
    left = compute_vrf_node(vrf_seed, height - 1, 2 * index)
    right = compute_vrf_node(vrf_seed, height - 1, 2 * index + 1)
    return keccak256(left + right)
```

##### New `compute_vrf_root`

*[New in PQ]*

```python
def compute_vrf_root(vrf_seed: Bytes32) -> Root:
    """
    Return the root of the VRF tree derived from ``vrf_seed``.
    """
    return Root(compute_vrf_node(vrf_seed, VRF_TREE_DEPTH, Uint64(0)))
```

##### New `compute_vrf_proof`

*[New in PQ]*

```python
def compute_vrf_proof(vrf_seed: Bytes32, slot: Slot) -> VRFProof:
    """
    Return the secret for ``slot`` of the VRF tree derived from ``vrf_seed``,
    followed by the Merkle branch of the leaf at index ``slot``.
    """
    branch = [
        compute_vrf_node(vrf_seed, Uint64(height), Uint64((slot // 2**height) ^ 1))
        for height in range(VRF_TREE_DEPTH)
    ]
    return VRFProof(data=[compute_vrf_secret(vrf_seed, Uint64(slot))] + branch)
```

#### XMSS public key

*[New in PQ]*

A validator's XMSS private key, `privkey`, is a 32-byte seed from which its
leanXMSS key is derived. It must be securely generated along with the resultant
XMSS public key. This `privkey` must be "hot", that is, constantly available to
sign data throughout the lifetime of the validator.

A node operator uses one XMSS key for all the validators under its control. Each
of them registers its public key in Heze, with a proof of possession that names
the validator and that the key signs at leaf 0. A validator cannot be moved to
another node operator, so the holder of the key signs for the validator until it
has exited, and whoever holds the key can get the validator slashed.

## Validator assignments

The upgrade changes the active set of the epoch before it and of the upgrade
epoch, after their seeds are fixed. A validator computes its attestation and
proposer duties for the upgrade epoch and the next from the upgraded state, not
from a Heze state, and a client does not reuse a shuffling or proposer lookahead
it cached for them before the upgrade. The PTC window is carried over.

A validator in the reserve has no duties. A registered one can be activated into
a seat that exits free at any finalized epoch, with no action of its own, so its
client should keep running and watch for its activation.

A replaced validator keeps its duties until the epoch at which it leaves the
active set, its `activation_eligibility_epoch`, and can still be slashed for
anything it signed while active, so its client should keep its slashing
protection until it has exited.

## Depositing after the upgrade

*[New in PQ]*

A new validator deposits to the deposit contract with `XMSS_DEPOSIT_PREFIX`
followed by its XMSS public key as the public key, and its VRF root as the first
32 bytes of the signature, the rest of which is ignored. It enters only if its
key is not registered, its first deposit alone is at least
`MIN_ACTIVATION_BALANCE`, and its effective balance is larger than that of the
smallest active validator when the deposit is applied, while consolidations are
not stopped; otherwise the validator sweep refunds it and the key cannot be used
again. Its withdrawal credentials must have the `0x01` or `0x02` prefix, since a
deposit with `0x00` credentials for a new validator is dropped. The deposit is
not signed, so another deposit with the same public key that is applied first
creates the validator with its own withdrawal credentials. A depositor should
preregister its key, or otherwise send its deposit privately, so that it is not
copied first.

To protect its deposit, a new validator can first preregister, binding its XMSS
public key to its withdrawal credentials and VRF root. It signs the binding at a
new leaf and submits it with the signature to the system contract, which
verifies the signature and emits a `ValidatorPreregistrationRequest` without it.
The validator waits until its binding is in `state.validator_preregistrations`,
then submits its deposit before the binding's `expiry_epoch`. Until then, a
deposit for the key is discarded unless its withdrawal credentials and VRF root
match the binding. If the binding is not stored, the key may already be
registered or in a deposit, so the validator generates a new key and
preregisters that one instead. Anyone can resubmit an expired binding, so a
validator that wants different credentials or VRF root uses a new key.

## Beacon chain responsibilities

All validator responsibilities remain unchanged other than those noted below.

### Block and sidecar proposal

#### Broadcasting `SignedProposerPreferences`

*[Modified in PQ]*

```python
def get_signed_proposer_preferences(
    store: Store,
    state: BeaconState,
    head_root: Root,
    proposal_slot: Slot,
    validator_index: ValidatorIndex,
    fee_recipient: ExecutionAddress,
    target_gas_limit: Uint64,
    # [Modified in PQ]
    privkey: Bytes32,
    # [New in PQ]
    leaf_index: Uint64,
) -> SignedProposerPreferences:
    proposal_epoch = compute_epoch_at_slot(proposal_slot)
    dependent_root = get_shuffling_dependent_root(store, head_root, proposal_epoch)
    preferences = ProposerPreferences(
        dependent_root=dependent_root,
        proposal_slot=proposal_slot,
        validator_index=validator_index,
        fee_recipient=fee_recipient,
        target_gas_limit=target_gas_limit,
    )
    domain = compute_domain(
        DOMAIN_PROPOSER_PREFERENCES,
        compute_fork_version(proposal_epoch),
        state.genesis_validators_root,
    )
    signing_root = compute_signing_root(preferences, domain)
    # [Modified in PQ]
    signature = xmss_sign(privkey, leaf_index, signing_root)
    return SignedProposerPreferences(message=preferences, signature=signature)
```

#### Constructing the `BeaconBlockBody`

##### Randao reveal

*[Modified in PQ]*

Set `block.body.randao_reveal` to `compute_vrf_proof(vrf_seed, block.slot)`, the
proposer's VRF proof for `block.slot`.

##### Attestations

*[Modified in PQ]*

Attestations are not aggregated. The proposer includes in its block the
`Attestation`s that it received on the attestation subnets, each cast by one
node operator. It passes those that are valid for inclusion in the block, in
order of priority, to `compute_block_attestations`, which skips one that is not
for the committee of its slot, whose attesters are not under the control of one
node operator, whose signature does not verify in the block's pre-state, or that
adds no attester to the earlier ones with its data, and stops at the per-block
limit. Gossip checked each attestation against another state, which another
branch can give other committees or public keys. A node that verified the same
signature for the same public key and signing root need not verify it again.

```python
def compute_block_attestations(
    state: BeaconState,
    attestations: Sequence[Attestation],
) -> Sequence[Attestation]:
    """
    Return the attestations of ``attestations`` to include in a block on top of
    ``state``, in order.
    """
    block_attestations: list[Attestation] = []
    attesters: dict[Root, set[ValidatorIndex]] = {}
    for attestation in attestations:
        if len(block_attestations) == MAX_ATTESTATION_SIGNATURES_PER_BLOCK:
            break
        data = attestation.data
        # Skip an attestation that is not for the committee of its slot in
        # ``state``, or that is not valid in ``state``, as when it was checked
        # against another branch
        committee_index = CommitteeIndex(0)
        if get_committee_indices(attestation.committee_bits) != [committee_index]:
            continue
        committee = get_beacon_committee(state, data.slot, committee_index)
        if len(attestation.aggregation_bits) != len(committee):
            continue
        indexed_attestation = get_indexed_attestation(state, attestation)
        if not is_valid_indexed_attestation(state, indexed_attestation):
            continue
        # Skip an attestation that adds no attester for its data
        data_root = hash_tree_root(data)
        if data_root not in attesters:
            attesters[data_root] = set()
        attesting_indices = set(indexed_attestation.attesting_indices)
        if attesting_indices.issubset(attesters[data_root]):
            continue
        attesters[data_root] = attesters[data_root].union(attesting_indices)
        block_attestations.append(attestation)
    return block_attestations
```

A block holds at most `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` attestation
signatures, one for each attestation and two for each attester slashing, so the
proposer leaves room for the attester slashings that it includes. After missed
slots, the attestations of several slots wait for one block and can exceed the
limit. An attestation costs the same block space however many validators it
marks, so the proposer orders the attestations by the reward they bring:

1. Those with attesters that the chain does not yet credit for the data's target
   epoch with the flags the attestation would earn come first. Others earn
   nothing, and the proposer leaves them out.
2. Among those, the previous slot's come first, since only they earn the head
   flag, then those still timely for the source flag, then the rest, those with
   a target in the previous epoch first, since they all leave the includable
   range at the next epoch boundary.
3. Within a slot, attestations that earn more come first, so the limit leaves
   out the least reward.

##### Voluntary exits

*[Modified in PQ]*

The block body no longer has `voluntary_exits`. To exit a validator, its node
operator signs the exit, which names the validator by its index, at a new leaf
and submits it with the signature to the system contract, which verifies the
signature and emits a `VoluntaryExitRequest` without it. Anyone can submit a
signed exit, not only the validator's withdrawal address.

##### Sync committee

*[Modified in PQ]*

Sync committees are removed, so the block body has no `sync_aggregate`.

##### BLS to execution changes

*[Modified in PQ]*

`BLSToExecutionChange` is removed, so the block body has no
`bls_to_execution_changes`.

##### Payload attestations

*[Modified in PQ]*

The block body has no `payload_attestations`. The payload timeliness committee
still broadcasts its votes, which fork choice uses.

##### Execution requests

*[Modified in PQ]*

*Note*: The function `get_execution_requests` is modified to parse the voluntary
exit and validator preregistration requests.

```python
def get_execution_requests(execution_requests_list: Sequence[bytes]) -> ExecutionRequests:
    deposits = DepositRequests()
    withdrawals = WithdrawalRequests()
    consolidations = ConsolidationRequests()
    builder_deposits = BuilderDepositRequests()
    builder_exits = BuilderExitRequests()
    validator_pq_registrations = ValidatorPQRegistrationRequests()
    builder_pq_registrations = BuilderPQRegistrationRequests()
    # [New in PQ]
    voluntary_exits = VoluntaryExitRequests()
    # [New in PQ:EIP8205]
    validator_preregistrations = ValidatorPreregistrationRequests()

    request_types = [
        DEPOSIT_REQUEST_TYPE,
        WITHDRAWAL_REQUEST_TYPE,
        CONSOLIDATION_REQUEST_TYPE,
        BUILDER_DEPOSIT_REQUEST_TYPE,
        BUILDER_EXIT_REQUEST_TYPE,
        VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
        BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
        # [New in PQ:EIP8205]
        VALIDATOR_PREREGISTRATION_REQUEST_TYPE,
        # [New in PQ]
        VOLUNTARY_EXIT_REQUEST_TYPE,
    ]

    prev_request_type = None
    for request in execution_requests_list:
        request_type, request_data = request[0:1], request[1:]

        # Check that the request type is valid
        assert request_type in request_types
        # Check that the request data is not empty
        assert len(request_data) != 0
        # Check that requests are in strictly ascending order
        # Each successive type must be greater than the last with no duplicates
        assert prev_request_type is None or prev_request_type < request_type
        prev_request_type = request_type

        if request_type == DEPOSIT_REQUEST_TYPE:
            deposits = ssz_deserialize(DepositRequests, request_data)
        elif request_type == WITHDRAWAL_REQUEST_TYPE:
            withdrawals = ssz_deserialize(WithdrawalRequests, request_data)
        elif request_type == CONSOLIDATION_REQUEST_TYPE:
            consolidations = ssz_deserialize(ConsolidationRequests, request_data)
        elif request_type == BUILDER_DEPOSIT_REQUEST_TYPE:
            builder_deposits = ssz_deserialize(BuilderDepositRequests, request_data)
        elif request_type == BUILDER_EXIT_REQUEST_TYPE:
            builder_exits = ssz_deserialize(BuilderExitRequests, request_data)
        elif request_type == VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE:
            validator_pq_registrations = ssz_deserialize(
                ValidatorPQRegistrationRequests, request_data
            )
        elif request_type == BUILDER_PQ_REGISTRATION_REQUEST_TYPE:
            builder_pq_registrations = ssz_deserialize(BuilderPQRegistrationRequests, request_data)
        # [New in PQ:EIP8205]
        elif request_type == VALIDATOR_PREREGISTRATION_REQUEST_TYPE:
            validator_preregistrations = ssz_deserialize(
                ValidatorPreregistrationRequests, request_data
            )
        # [New in PQ]
        elif request_type == VOLUNTARY_EXIT_REQUEST_TYPE:
            voluntary_exits = ssz_deserialize(VoluntaryExitRequests, request_data)

    return ExecutionRequests(
        deposits=deposits,
        withdrawals=withdrawals,
        consolidations=consolidations,
        builder_deposits=builder_deposits,
        builder_exits=builder_exits,
        validator_pq_registrations=validator_pq_registrations,
        builder_pq_registrations=builder_pq_registrations,
        # [New in PQ]
        voluntary_exits=voluntary_exits,
        # [New in PQ:EIP8205]
        validator_preregistrations=validator_preregistrations,
    )
```

#### Packaging into a `SignedBeaconBlock`

##### State root

*[Modified in PQ]*

```python
def compute_new_state_root(state: BeaconState, block: BeaconBlock) -> Root:
    temp_state: BeaconState = state.copy()
    # [Modified in PQ]
    signed_block = SignedBeaconBlock(message=block, signature=XMSSSignature())
    state_transition(temp_state, signed_block, validate_result=False)
    return hash_tree_root(temp_state)
```

##### Signature

*[Modified in PQ]*

`signed_block = SignedBeaconBlock(message=block, signature=block_signature)`,
where `block_signature` is obtained from:

```python
def get_block_signature(
    state: BeaconState,
    block: BeaconBlock,
    # [Modified in PQ]
    privkey: Bytes32,
    # [New in PQ]
    leaf_index: Uint64,
) -> XMSSSignature:
    domain = get_domain(state, DOMAIN_BEACON_PROPOSER, compute_epoch_at_slot(block.slot))
    signing_root = compute_signing_root(block, domain)
    # [Modified in PQ]
    return xmss_sign(privkey, leaf_index, signing_root)
```

### Attesting

*[Modified in PQ]*

A slot has a single committee,
`committee = get_beacon_committee(state, slot, CommitteeIndex(0))`. A node
operator creates, signs and broadcasts one attestation at each slot at which a
validator under its control is in the committee, for all of them together. It
does not attest for each of them separately, and it broadcasts no
`SingleAttestation`.

#### Construct attestation

*[Modified in PQ]*

The node operator creates `attestation`, an
[`Attestation`](./beacon-chain.md#attestation) object.

##### Aggregation bits

*[Modified in PQ]*

- Let `attestation.aggregation_bits` be an `AggregationBits` of length
  `len(committee)`, where the bit of the index in `committee` of each validator
  under the control of the node operator is set to `0b1`.
- Let `attestation.committee_bits` be a `CommitteeBits` whose first bit is set
  to `0b1`.

*Note*: Calling `get_attesting_indices(state, attestation)` should return the
members of `committee` that are in
`get_node_operator_validator_indices(state, pubkey)`, where `pubkey` is the XMSS
public key of the node operator.

##### Signature

*[Modified in PQ]*

Set `attestation.signature = attestation_signature` where
`attestation_signature` is obtained from:

```python
def get_attestation_signature(
    state: BeaconState,
    attestation_data: AttestationData,
    # [New in PQ]
    attesting_indices: Sequence[ValidatorIndex],
    # [Modified in PQ]
    privkey: Bytes32,
    # [New in PQ]
    leaf_index: Uint64,
) -> XMSSSignature:
    domain = get_domain(state, DOMAIN_BEACON_ATTESTER, attestation_data.target.epoch)
    # [Modified in PQ]
    indexed_attestation_data = IndexedAttestationData(
        attesting_indices=AttestingIndices(data=sorted(attesting_indices)),
        data=attestation_data,
    )
    signing_root = compute_signing_root(indexed_attestation_data, domain)
    return xmss_sign(privkey, leaf_index, signing_root)
```

#### Broadcast attestation

*[Modified in PQ]*

The node operator broadcasts `attestation` to the associated attestation subnet,
the `beacon_attestation_{subnet_id}` pubsub topic, with
`subnet_id = compute_subnet_for_attestation(committees_per_slot, attestation.data.slot, CommitteeIndex(0))`
and
`committees_per_slot = get_committee_count_per_slot(state, attestation.data.target.epoch)`.

### Attestation aggregation

*[Modified in PQ]*

Attestations are not aggregated. A validator is never an aggregator, and sends
no `SignedAggregateAndProof`.

### Sync committees

*[Modified in PQ]*

Sync committees are removed, so a validator has no sync committee duties.

### Payload timeliness attestation

#### Constructing the `PayloadAttestationMessage`

*[Modified in PQ]*

```python
def get_payload_attestation_message_signature(
    state: BeaconState,
    attestation: PayloadAttestationMessage,
    # [Modified in PQ]
    privkey: Bytes32,
    # [New in PQ]
    leaf_index: Uint64,
) -> XMSSSignature:
    domain = get_domain(state, DOMAIN_PTC_ATTESTER, compute_epoch_at_slot(attestation.data.slot))
    signing_root = compute_signing_root(attestation.data, domain)
    # [Modified in PQ]
    return xmss_sign(privkey, leaf_index, signing_root)
```

## Protection best practices

*[Modified in PQ]*

An XMSS key MUST NOT sign two different messages at the same leaf, because that
exposes the leaf and lets others forge signatures at it. A validator client
SHOULD therefore sign each message at a new leaf, and record that the leaf is
used before releasing the signature. Like the slashing protection database, this
record must survive restarts and move with the key. It covers every message the
key signs, including its preregistration and its voluntary exit. A node
operator's key is one key, so there is one record for all the validators under
its control. The key never signs at leaf 0 after the upgrade, since
`xmss_verify` rejects a signature there.

A node operator's signature of an attestation is evidence of the vote of every
validator that the attestation marks, so the slashing protection of a node
operator checks the vote against the record of each of them before it signs.
