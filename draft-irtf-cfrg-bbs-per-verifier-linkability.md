%%%
title = "BBS per Verifier Linkability"
abbrev = "BBS per Verifier Linkability"
ipr= "trust200902"
area = "Internet"
workgroup = "CFRG"
submissiontype = "IRTF"
keyword = [""]

[seriesInfo]
name = "Internet-Draft"
value = "draft-irtf-cfrg-bbs-per-verifier-linkability-latest"
status = "informational"
stream = "IRTF"

[[author]]
initials = "V."
surname = "Kalos"
fullname = "Vasilis Kalos"
#role = "editor"
organization = "MATTR"
  [author.address]
  email = "vasilis.kalos@mattr.global"

[[author]]
initials = "G."
surname = "Bernstein"
fullname = "Greg Bernstein"
#role = "editor"
organization = "Grotto Networking"
  [author.address]
  email = "gregb@grotto-networking.com"

%%%

.# Abstract

The BBS Signatures scheme describes a multi-message digital signature, that supports selectively disclosing the messages through unlinkable presentations, built using zero-knowledge proofs. Each BBS proof reveals no information other than the signed messages that the Prover chooses to disclose in that specific instance. As such, the Verifier (i.e., the recipient) of the BBS proof, may not be able to track those presentations over time. Although in many applications this is desirable, there are use cases that require the Verifier be able to track the BBS proofs they receive from the same Prover. Examples include monitoring the use of access credentials for abnormal activity, assertion of pseudonymous identity, monetization, etc. This document provides a mechanism for binding prover secret material for pseudonym creation to a BBS signature and shows how to use this bound information for the creation of context dependent pseudonyms in BBS proofs.

{mainmatter}

# Introduction

The BBS Signature Scheme, originally described in the academic work by Dan Boneh, Xavier Boyen, and Hovav Shacham [@?BBS04], is a signature scheme able to sign multiple messages at once, allowing for selectively disclosing those message while not revealing the signature it self. It does so by creating unlinkable, zero-knowledge proofs-of-knowledge of a signature value on (among other) the disclosed set of messages. More specifically, the BBS Prover, will create a BBS proof that if validated by the Verifier, guarantees that the prover knows a BBS signature on the disclosed messages, guaranteeing the revealed messages authenticity and integrity.

The BBS Proof is by design unlinkable, meaning that given two different BBS proofs, there is no way to tell if they originated from the same BBS signature. This means that if a Prover does not reveal any other identifying information (for example if they are using proxies to hide their IP address etc.), the Verifier of the proof will not be able "track" or "correlate" the different proof presentations or the Provers activity via cryptographic artifacts. This helps enhance user privacy in applications where the Verifier only needs to know that the Prover is in possession of a valid BBS signature over a list of disclosed messages.

In some applications, however, a Verifier needs to track the presentations made by the Prover over time, as to provide security monitoring, monetization services, configuration persistence etc. In other applications a Prover may wish to assert a pseudonymous identity associated with a signature from an issuer. To promote privacy, the Prover should not be forced to reveal or be bound to a unique identifier that would remain constant across proof presentations to different Verifiers and which could be used to link a Provers interactions with different Verifiers.

The goal of this document is to provide a way for a Verifier to track the proof presentations that are intended for them, while at the same time not allowing the tracking of the Prover's activities with other Verifiers. This is done through the use of a cryptographic pseudonyms.

A cryptographic pseudonym, or pseudonym for short, as defined by this document, is a value that will be computed from two parts. One part is the pseudonym secret value (`nym_secret`) which is known only to the prover and a context value (`context_id`) that is known by both prover and verifier. The pseudonym value is computed in such a way that it is computationally infeasible to link to pseudonyms to the same pseudonym secret, i.e., holder for two different context values.

**Editor note**: this is being updated to add "committed disclosure" functionality and to reuse the updated Blind BBS core and utility functions. This note  will be removed when the process is completed.

## Pseudonyms Bound to BBS Signatures

The BBS signature scheme is based on a three party model of *signer* (aka issuer), *prover* (aka user or holder), and *verifier*.  A *prover* obtains a BBS signature from a *signer* over a list of *messages* and presents a BBS proof (of signature possession) along with a selectively disclosed subset of the BBS *messages* to a verifier. Each BBS proof generated is unlinkable to other BBS proofs derived from the same signature and from the BBS signature itself. If the disclosed subset of BBS *messages* are not linkable then the presentations cannot be linked.

BBS pseudonyms extend the BBS signature scheme to "bind" a "pseudonym secret" to a BBS signature retaining all the properties of the BBS signature scheme: (a) a short signature over multiple messages, (b) selective disclosure of a subset of messages from *prover* to *verifier*, (c) unlinkable proofs.

In addition BBS pseudonyms provide for:

1. A essentially unique identifier, a pseudonym, bound to a proof of signature whose linkability is under the control of the *prover* in conjunction with a *verifier* via the selection of a "context". Such a pseudonym can be used when a *prover* revisits a *verifier* to allow a *verifier* to recognize the prover when they return or for the *prover* to assert their pseudonymous identity when visiting a *verifier*
2. Assurance of per *signer* uniqueness of the "pseudonym secret", i.e., the *signer* assures that the pseudonyms that will be guaranteed by the signature have not been used with any other signature issued by the signer (unless a signature is intentionally reissued).
3. The *signer* cannot track the *prover* presentations to *verifiers* based on pseudonym values.
4. Colluding *verifiers* sharing BBS proofs with pseudonyms cannot link proofs or pseudonyms across "contexts".

To realize the above feature set we embed a two part pseudonym capability into the BBS signature scheme. The pseudonym's cryptographic value will be computed from a secret part, which we call the *`nym_secret`* and a part that is public or at least shared between the *prover* and one or more *verifiers*. The public part we call the *`context_id`*. The pseudonym is calculated from these two pieces using discrete exponentiation. This is similar to the computations in [@?Lys00] and [@?ABC14]. The pseudonym is presented to the *verifier* along with a ZKP that the *prover* knows the *`nym_secret`* and used it and the *`context_id`* to compute the pseudonym value. A similar proof mechanism was used in [@?Lys00].

To bind a pseudonym to a BBS signature we have the *signer* utilized Blind BBS signatures and essentially sign over a commitment to the *`nym_secret`*. Hence only a prover that knows the *`nym_secret`* can generate a BBS proof from the signature (and also generate the pseudonym proof).

As in [@?Lys00] we are concerned with the possibility of a dishonest user and hence require that the *`nym_secret`* = *`prover_nym`* + *`signer_nym_entropy`* be the sum of two parts where the *`prover_nym`* is a provers secret and only sent to the *signer* in a binding and hiding commitment. The *`signer_nym_entropy`* is "blindly added" in by the *signer* during the signing procedure and sent back to the *prover* along with the signature. Note the order of operations. The *prover* chooses their (random) *`prover_nym`* and commits to it. They then send the commitment along with a ZKP proof that the commitment is correctly calculated. The *signer* verifies the commitment to the *`prover_nym`* then generates the *`signer_nym_entropy`* and "blindly adds" it to the *`prover_nym`* during the signature process. Note that this can be done since we sign over the commitment and we know the generator for the commitment.

This document will define new BBS Interfaces for use with pseudonyms, however it will not define new ciphersuites. Rather it will re-use the ciphersuites defined in [@!I-D.irtf-cfrg-bbs-blind-signatures].

## Cryptographic Pseudonyms: A Short History

The discussion of cryptographic pseudonyms for privacy preservation has a long history, with Chaum's 1985 popular article "Security without identification: transaction systems to make big brother obsolete" [@?Chaum85] addressesing many of the features of such systems such as unlinkability and constraints on their use such as one pseudonym per organization and accountability for pseudonym use. Although Chaum's proposal makes use of different cryptographic primitives than we will use here, one can see similarities in the use of both secret and "public" information being combined to create a cryptographic pseudonym.

Lysyanskaya's 2000 paper [@?Lys00] also addresses the unlinkable aspects of pseudonyms but also provides protections against dishonest users. In addition they provide practical contructions similar to those used in our draft based on discrete logarithm and sigma protocol based ZKPs. Finally as part of the ABC4Trust project [@?ABC14] three flavors of pseudonyms were defined:

1. *Verifiable pseudonyms* are pseudonyms derived from an underlying secret key.
2. *Certified pseudonyms* are verifiable pseudonyms derived from a secret key that also underlies an issued credential.
3. *Scope-exclusive pseudonyms* are verifiable pseudonyms that are guaranteed to be unique per scope string and per secret key.

The BBS based pseudonyms in our draft are aimed primarily at providing the functionality of the pseudonym flavors 2. and 3. above.

## BBS Pseudonym Example Applications

### Certifiable Pseudonyms

In this case the *prover* gets to choose and assert a "pseudonymous identity" bound to a signature (credential) from an *issuer*.

The *prover* can choose this "pseudonymous identity" through its choice of a *context_id* that will then be shared with along with the cryptographic pseudonym with a *verifier*. Note that the combination of (*context_id*, *cryptographic_pseudonym*) forms the "pseudonymous identity" that is bound to the BBS signature. By changing the *context_id* the *prover* can choose a new "pseudonymous identity" however, within the cryptographic limitations of BBS and the pseudonym computations, no other prover should be able to assert this "pseudonymous identity". This is confirmed by the *verifier* during BBS pseudonym proof validation and utilizes the *signers* public key.

The mechanisms in this draft permit the *issuer* to guarantee that the *nym_secret* is essentially unique to and by the issuer, though not known to the issuer. Further enhancing the "pseudonymous identity".

The *prover* and no one else without the *nym_secret* and signature can produce a proof that they "own" the "pseudonymous identity".

### Scope Exclusive Pseudonyms

In this case a *verifier* or group of *verifiers* needs to know if the same *prover* is presenting a BBS proof of signature along with some selectively disclosed information (BBS messages) on subsequent presentations.

We assume that no linkable information is contained in the disclosed messages or information that can be obtained from other layers in the application/communications stack.

To do this a *verifier* requires that the *prover* use a *context_id* that the *verifier* specifies. In this case the *verifier* can use the *cryptographic pseudonym* to link subsequent proof presentations from the same *prover*. However, *cryptographic pseudonyms* from *verifiers* that specify different *context_ids* cannot, within the cryptographic assumptions of the pseudonym computation be linked to each other. This provides the *verifier* with limited linkability to a *prover* and a *prover* unlinkability across *verifiers* using **different** *context_ids*.

### Scope Exclusive Pseudonyms with Monitoring

In this case third party monitoring of interactions between *prover* and *verifier* is required.

For example (completely fictitious) suppose the signature (credential) certifies that the *prover* is qualified to purchase and store some type of controlled substance, e.g., a class of potentially hazardous chemicals. To avoid price fixing or leakage of secret chemical formulas the *prover* purchases these chemicals under a *verifier* (vendor) specific pseudonym. Which prevents the different vendors from colluding on prices or seeing all the chemicals being purchase by a given prover.

However for public safety, hording prevention, etc... verifiers (vendors) are required to report all purchase to a 3rd party monitor along with the pseudonym under which the purchases were made (and the *context_id* of the vendor). To allow the third party monitor to link these pseudonyms to a *prover*, the prover would be required to reveal the *nym_secret* associated with this credential only to the *monitor*.

Note that this is why this specification separates *nym_secrets* from other secrets (blind BBS messages) that might be used to "bind" a credential to a *prover*.

## Terminology

The following terminology is used throughout this document:

SK
: The secret key for the signature scheme.

PK
: The public key for the signature scheme.

L
: The total number of signed messages.

R
: The number of message indexes that are disclosed (revealed) in a proof-of-knowledge of a signature.

U
: The number of message indexes that are undisclosed in a proof-of-knowledge of a signature.

scalar
: An integer between 0 and r-1, where r is the prime order of the selected groups, defined by each ciphersuite (see also [Notation](#notation)).

generator
: A valid point on the selected subgroup of the curve being used that is employed to commit a value.

signature
: The digital signature output.

presentation\_header (ph)
: A payload generated and bound to the context of a specific spk.

INVALID, ABORT
: Error indicators. INVALID refers to an error encountered during the Deserialization or Procedure steps of an operation. An INVALID value can be returned by a subroutine and handled by the calling operation. ABORT indicates that one or more of the initial constraints defined by the operation are not met. In that case, the operation will stop execution. An operation calling a subroutine that aborted **MUST** also immediately abort.

## Notation

The following notation and primitives are used:

a || b
: Denotes the concatenation of octet strings a and b.

I \\ J
: For sets I and J, denotes the difference of the two sets i.e., all the elements of I that do not appear in J, in the same order as they were in I.

X\[a..b\]
: Denotes a slice of the array `X` containing all elements from and including the value at index `a` until and including the value at index `b`. Note when this syntax is applied to an octet string, each element in the array `X` is assumed to be a single byte.

X\[-n\]
: Denotes the last `n` element of the array X

range(a, b)
: For integers a and b, with a <= b, denotes the ascending ordered list of all integers between a and b inclusive (i.e., the integers "i" such that a <= i <= b).

length(input)
: Takes as input either an array or an octet string. If the input is an array, returns the number of elements of the array. If the input is an octet string, returns the number of bytes of the inputted octet string.

Terms specific to pairing-friendly elliptic curves that are relevant to this document are restated below, originally defined in [@!I-D.irtf-cfrg-pairing-friendly-curves].

E1, E2
: elliptic curve groups defined over finite fields. This document assumes that E1 has a more compact representation than E2, i.e., because E1 is defined over a smaller field than E2. For a pairing-friendly curve, this document denotes operations in E1 and E2 in additive notation, i.e., P + Q denotes point addition and x \* P denotes scalar multiplication.

G1, G2
: subgroups of E1 and E2 (respectively) having prime order r.

GT
: a subgroup, of prime order r, of the multiplicative group of a field extension.

e
: G1 x G2 -> GT: a non-degenerate bilinear map.

r
: The prime order of the G1 and G2 subgroups.

BP1, BP2
: base (constant) points on the G1 and G2 subgroups respectively.

Identity\_G1, Identity\_G2, Identity\_GT
: The identity element for the G1, G2, and GT subgroups respectively.

hash\_to\_curve\_g1(ostr, dst) -> P
: A cryptographic hash function that takes an arbitrary octet string as input and returns a point in G1, using the hash\_to\_curve operation defined in [@!RFC9380] and the inputted dst as the domain separation tag for that operation (more specifically, the inputted dst will become the DST parameter for the hash\_to\_field operation, called by hash\_to\_curve).

point\_to\_octets\_g1(P) -> ostr, point\_to\_octets\_g2(P) -> ostr
: returns the canonical representation of the point P for the respective subgroup as an octet string. This operation is also known as serialization.

octets\_to\_point\_g1(ostr) -> P, octets\_to\_point\_g2(ostr) -> P
: returns the point P in the respective prime-order subgroup corresponding to the canonical representation ostr, or INVALID. Deserialization follows Section 5.4 of [@!I-D.irtf-cfrg-pairing-friendly-curves], including subgroup validation.

# Conventions and Definitions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [@!RFC2119] [@!RFC8174] when, and only when, they appear in all capitals, as shown here.

# BBS and Blind BBS Signature Scheme Operations

This document makes use of various operations defined by the BBS Signature Scheme document [@!I-D.irtf-cfrg-bbs-signatures] and [@!I-D.irtf-cfrg-bbs-blind-signatures]. For clarity, whenever an operation will be used defined in [@!I-D.irtf-cfrg-bbs-signatures] or [@!I-D.irtf-cfrg-bbs-blind-signatures], it will be prefixed by "BBS." or "Blind." (e.g., "BBS.CoreVerify" etc.). More specifically, the operations used are the following:

- `BBS.CoreVerify`: Refers to the `CoreVerify` operation defined in [@!I-D.irtf-cfrg-bbs-signatures, section 3.6.2].
- `BBS.create_generators`: Refers to the `create_generators` operation defined in [@!I-D.irtf-cfrg-bbs-signatures, section 4.1.1].
- `BBS.calculate_random_scalars`: Refers to the `calculate_random_scalars` operation defined in [@!I-D.irtf-cfrg-bbs-signatures, section 4.2.1].
- `BBS.hash_to_scalar`: Refers to the `hash_to_scalar` operation defined in [@!I-D.irtf-cfrg-bbs-signatures, section 4.2.2].
- `BBS.calculate_domain`: Refers to the `calculate_domain` operation defined in [@!I-D.irtf-cfrg-bbs-signatures, section 4.2.3].
- `BBS.octets_to_signature`: Refers to the `octets_to_signature` operation defined in [@!I-D.irtf-cfrg-bbs-signatures, section 4.2.5.3].
- `BBS.octets_to_pubkey`: Refers to the `octets_to_pubkey` operation defined in [@!I-D.irtf-cfrg-bbs-signatures, section 4.2.5.6].
- `Blind.deserialize_and_validate_commit`: Refers to the `deserialize_and_validate_commit` operation defined in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 5.1.2].
- `Blind.CoreCommit`: Refers to the `CoreCommit` operation defined in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 5.3.3].
- `Blind.FinalizeBlindSign`: Refers to the `FinalizeBlindSign` operation defined in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 5.3.5].
- `Blind.messages_to_scalars`: Refers to the `messages_to_scalars` operation defined in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 6.1].
- `Blind.B_calculate`: Refers to the `B_calculate` operation defined in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 6.2].
- `Blind.proof_to_octets`: Refers to the `proof_to_octets` operation defined in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 6.3.3].
- `Blind.octets_to_proof`: Refers to the `octets_to_proof` operation defined in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 6.3.4].

# Sigma Protocol Operations {#sigma-protocol-operations}

The pseudonym proof is a Sigma protocol for linear relations [@!I-D.irtf-cfrg-sigma-protocols], made non-interactive with the Fiat-Shamir transformation of [@!I-D.irtf-cfrg-fiat-shamir], as in [@!I-D.irtf-cfrg-bbs-blind-signatures]. This document uses the Sigma protocol operations and definitions listed in [@!I-D.irtf-cfrg-bbs-blind-signatures, section 4], namely `ValidateInstance`, `ProveCompact`, `VerifyCompact`, the relation notation and AND composition, and the definitions they rely on. It uses the same compact NARG string format and the `sigma-proofs_Shake128_BLS12381` ciphersuite, for both BBS ciphersuites of (#ciphersuites), so implementations of `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_SIGMA-SHAKE128_` also need SHAKE128. Like [@!I-D.irtf-cfrg-bbs-blind-signatures], this document is aligned with draft-irtf-cfrg-sigma-protocols-04 and draft-irtf-cfrg-fiat-shamir-04.


# Key Concepts

A *pseudonym* will be cryptographically generated for each prover-context of usage pair. Its value is dependent on a pseudonym secret (`nym_secret`) and a context identifier (`context_id`).

## Context Identifier

The Context Identifier (`context_id`) is an octet string that represents a specific context of usage, within which, the pseudonym will have a constant value. Context Identifiers can take the form of unique Verifier Identifiers, Session Identifiers etc., depending on the needs of the application. Verifiers will be able to use the pseudonym values to track the presentations generated by a Prover, using the same signature, for that specific context.

## Prover Pseudonym Secret

The *Prover* pseudonym secret (`nym_secrets`) is a vector of one or more secret scalars used in the pseudonym calculation procedure of (#pseudonym-calculation-procedure). The *Prover* needs to keep this information secret as its name indicates. For a BBS signature that supports pseudonyms to be generated, the blind issuance procedure described in BBS Blind Signatures ([@!I-D.irtf-cfrg-bbs-blind-signatures]) will be used, where the *Prover* will send a commitment to the `nym_secrets` vector to the *Signer*. The last value of the `nym_secrets` list will be updated with entropy chosen by the *Signer* (called `signer_nym_entropy`). This prevents malicious actors from re-using a stolen `nym_secrets` vector or *Prover* commitment.

The *prover_nyms* is a a vector of prover secret scalars and is only sent to the *signer* in a binding and hiding commitment. The *signer_nym_entropy* is "blindly added" in by the *signer* during the signing procedure of (#blind-issuance) and sent back to the *prover* along with the signature.

## Pseudonyms

The *pseudonym* is a cryptographic value computed by the prover based on the `nym_secrets` and the `context_id`. At a high level this is computed as a function of the `context_id` and the `nym_secrets` value. See Section (#pseudonym-calculation-procedure) for details. The pseudonym is sent to a verifier along with the BBS proof.

This document defines a pseudonym as point of the G1 group different from the Identity (`Identity_G1`) or the base point (`BP1`) of G1. A pseudonym remains constant for the same context, when combined with the same signature, but is unique (and unlinkable) across different contexts. In other words, when the Prover presents multiple BBS proofs with a pseudonym to a Verifier, the pseudonym value will be constant across those presentations, if the same `context_id` value is used. When presenting a BBS proof with a pseudonym to a different context, the pseudonym value will be different. Note that since pseudonyms are group points, their value will necessarily change if a different a ciphersuite with a different curve will be used. Serialization and deserialization of the pseudonym point **MUST** be done using the `point_to_octets_g1` and `octets_to_point_g1` defined by the BBS ciphersuite used (see [@!I-D.irtf-cfrg-bbs-blind-signatures, section 10]).

This document specifies pseudonyms to be BBS Interface specific (see [@!I-D.irtf-cfrg-bbs-signatures, section 3.2] for the definition of the BBS Interface). It is outside the scope of this document to provide a procedure for "linking" the pseudonyms that are used by different Interfaces or that are based on different ciphersuites. An option is for the Prover to present both pseudonyms with the relevant BBS proofs to the Verifier, and upon validation of both, the Verifier to internally link the 2 pseudonyms together.

# Pseudonym Calculation Procedure

The following pseudo-code describes how the pseudonym is calculated from the `nym_secrets` held by the Prover and the public context identifier. The pseudonym will be unique for different contexts (e.g., unique Verifier identifiers) and constant under constant inputs (i.e., the same `context_id` and `nym_secrets`). The `context_id` is an octet string representing the unique identifier of the context in which the pseudonym will have the same value. The `nym_secrets` value is a vector of scalars calculated from secret input provided by the Prover and random (but not secret) input provided by the Signer. This will guarantee uniqueness of the `nym_secrets` between different signatures and users.

```
OP = hash_to_curve_g1(context_id, api_id) // a point in the curve group G1
z = BBS.hash_to_scalar(context_id, api_id || "VECT_NYM_SECRETS")
poly = sum i = 0 to N-1 of nym_secrets[i]*z^i // in the scalar field
pseudonym = OP*poly // in the curve group G1
```

Additionally, the `nym_secrets` value will be signed by the BBS Signature. This will bind the pseudonym to a specific signature, held by the Prover. During proof generation, along the normal BBS proof, the Prover will generate a proof of correctness of the pseudonym, i.e., that it has the form described above, and that it was constructed from the `nym_secrets` signed by the BBS signature used to generate that proof.

# High Level Procedures and Information Flows

To prevent forgeries in all cases all BBS messages are signed with the inclusion of some form of the provider pseudonym secret (`nym_secret`). In addition the pseudonym is always computed by the prover and sent with the proof to the verifier. While two different variations of signature and proof generation are given below based on the previously discussed unlinkability requirements there **MUST** be only one verification algorithm for the verifier to use.

1. The Prover computes their input for the `nym_secrets` (called `prover_nyms`) and retained for use when calculating the `nym_secrets` value.
2. The Prover will wrap up in a cryptographic commitment using the *CommitWithNym* procedures of Blind BBS the messages they want to include in the signature (`blind_messages`) and the `prover_nyms` value, generating a `commitment_with_proof` and a `secret_prover_blind`.
3. The `commitment_with_proof` is conveyed to the signer which then uses the signing procedures in Section (#signature-generation-and-verification-with-pseudonym) to create a BBS signature and their input for the `nym_secrets` value, called `signer_nym_entropy`. They will convey both to the Prover.
4. On receipt of the signature and the `signer_nym_entropy` value, the Prover verifies the signature using the procedure of section (#signature-generation-and-verification-with-pseudonym) and calculates the `nym_secrets` value by adding their `prover_nyms` secret and the provided `signer_nym_entropy` values as detailed in later sections.
5. The Prover computes the *pseudonym* based on the `nym_secrets` and the pseudonym's context identifier `context_id`.
6. The Prover generates a proof using `nym_secrets`, `secret_prover_blind`, `signature`, `messages`, `blind_messages` and the indexes of the messages to be reveled from those two lists (i.e., `disclosed_indexes` and `disclosed_committed_indexes`)  using the procedures of Section (#proof-generation-with-pseudonym).
7. The Prover conveys the `proof` and `pseudonym` to the verifier. The verifier uses the procedure of Section (#proof-verification-with-pseudonym) to verify the proof.

# BBS Pseudonym Interface

The following section defines a BBS Interface that will make use of per-origin pseudonyms where the `nym_secrets` value is only known to the prover. The identifier of the Interface, api_id,  is defined as `ciphersuite_id || H2G_HM2S_PSEUDONYM_`, where `ciphersuite_id` the unique identifier of the BBS ciphersuite used, one of those defined in [@!I-D.irtf-cfrg-bbs-blind-signatures].

The prover create a `prover_nyms` value and keeps it secret. Only sending a commitment on the `prover_nyms`, with the corresponding proof of correctness, that the signer will use when creating the signature.

## Signature Generation and Verification with Pseudonym

### Blind Commitment

This section will describe the steps with which the Signer will generate a blind signature over an array of messages provided (and committed) by the Prover (`blind_messages`) and the Prover's secret vector `prover_nyms`. During signature generation, the Signer will add their own randomness into the pseudonym secret. This will ensure that the pseudonym secret will always be unique, among different signature generation events.

Initially, the Prover will chose a set of messages `blind_messages` that they want to be included in the signature, without reveling them to the Signer. They also choose a nonempty vector of random scalars, `prover_nyms`.

```
(commitment_with_proof, secret_prover_blind) = CommitWithNym(
                                                   blind_messages,
                                                   prover_nyms,
                                                   api_id)

Inputs:

- blind_messages (OPTIONAL), a vector of objects of the form
                    {flag: string, value: octets}, with flag values in
                    the set ["HASH", "RAW"], and value the raw
                    individual message octets. If not supplied, it
                    defaults to the empty array "()".
- prover_nyms (**REQUIRED**), a nonempty vector of random scalars.
- api_id (**OPTIONAL**), octet string. If not supplied it defaults to the
                     empty octet string ("").

Outputs:

- (commitment_with_proof, secret_prover_blind), a tuple containing an
  octet string and a scalar in that order, or INVALID.

Deserialization:

1. if length(prover_nyms) < 1, return INVALID

Procedure:

1. committed_message_scalars = Blind.messages_to_scalars(
                                             blind_messages, api_id)
2. Append each scalar in prover_nyms to committed_message_scalars,
   in order.

3. blind_generators = BBS.create_generators(
                                  length(committed_message_scalars) + 1,
                                  "BLIND_" || api_id)

4. return Blind.CoreCommit(blind_generators,
                                      committed_message_scalars, api_id)
```

### Blind Issuance

The Signer generate a signature from a secret key (SK), the commitment with proof, the length_nym_secrets, the signer_nym_entropy and optionally over a `header` and vector of `messages` using
the BlindSignWithNym procedure shown below. The length of the nym vector parameter **MUST** be furnished by the prover along with the commitment with proof. See the security considerations section for the need for this parameter.

Typically the signer_nym_entropy will be a fresh random scalar, however in the case of
"reissue" of a signature for a prover who wants to keep their same pseudonymous identity this value can be reused for the same prover if desired.

```
blind_sig = BlindSignWithNym(SK, PK, commitment_with_proof,
                             length_nym_secrets, signer_nym_entropy,
                             header, messages)

Inputs:

- SK (**REQUIRED**), a secret key in the form outputted by the KeyGen
                 operation.
- PK (**REQUIRED**), an octet string of the form outputted by SkToPk
                 provided the above SK as input.
- commitment_with_proof (**REQUIRED**), the serialized commitment and
                                    proof returned by CommitWithNym.
- length_nym_secrets (**REQUIRED**), the length of the prover_nyms secret
                                vector.
- signer_nym_entropy (**REQUIRED**), a scalar value.
- header (**OPTIONAL**), an octet string containing context and application
                     specific information. If not supplied, it defaults
                     to an empty string ("").
- messages (OPTIONAL), a vector of objects of the form
                    {flag: string, value: octets}, with flag values in
                    the set ["HASH", "RAW"], and value the raw
                    individual message octets. If not supplied, it
                    defaults to the empty array ("()").

Parameters:

- api_id, the interface identifier.

Outputs:

- blind_sig, a blind signature encoded as an octet string; or INVALID.

Deserialization:

1. L = length(messages)

// Calculate the number of committed scalars, including prover_nyms.
2. M = length(commitment_with_proof)
3. M = M - octet_point_length - 2 * octet_scalar_length
4. if M < 0 or M mod octet_scalar_length != 0, return INVALID
5. M = M / octet_scalar_length
6. if length_nym_secrets < 1 or length_nym_secrets > M, return INVALID

Procedure:

1.  generators = BBS.create_generators(L + 1, api_id)
2.  blind_generators = BBS.create_generators(M + 1, "BLIND_" || api_id)

3.  commitment = Blind.deserialize_and_validate_commit(
                        commitment_with_proof, blind_generators, api_id)
4.  if commitment is INVALID, return INVALID

5.  message_scalars = Blind.messages_to_scalars(messages, api_id)

6. combined_header = header || I2OSP(length_nym_secrets, 8)
7.  res = Blind.B_calculate(PK, generators, blind_generators, commitment,
                                message_scalars, combined_header, api_id)
8.  if res is INVALID, return INVALID
9.  (B) = res
// Add in signer nym_entropy to the last prover_nym element
10.  B = B + blind_generators[-1] * signer_nym_entropy

11. blind_sig = Blind.FinalizeBlindSign(SK, B, api_id)

12. if blind_sig is INVALID, return INVALID
13. return blind_sig
```

### Verification and Finalization

The following operation both verifies the generated blind signature, as well as calculating and returning the final `nym_secrets`, used to calculate the pseudonym value during proof generation.

```
nym_secrets = VerifyFinalizeWithNym(PK,
                                    signature,
                                    header,
                                    messages,
                                    blind_messages,
                                    prover_nyms,
                                    signer_nym_entropy,
                                    secret_prover_blind)

Inputs:

- PK (**REQUIRED**), an octet string of the form outputted by the SkToPk
                 operation.
- signature (**REQUIRED**), an octet string of the form outputted by the
                        Sign operation.
- header (**OPTIONAL**), an octet string containing context and application
                     specific information. If not supplied, it defaults
                     to an empty string.
- messages (OPTIONAL), a vector of objects of the form
                    {flag: string, value: octets}, with flag values in
                    the set ["HASH", "RAW"], and value the raw
                    individual message octets. If not supplied, it
                    defaults to the empty array "()".
- blind_messages (OPTIONAL), a vector of objects of the form
                    {flag: string, value: octets}, with flag values in
                    the set ["HASH", "RAW"], and value the raw
                    individual message octets. If not supplied, it
                    defaults to the empty array "()".
- prover_nyms (**REQUIRED**), a nonempty vector of scalars.
- signer_nym_entropy (**OPTIONAL**), a scalar value. If not supplied, it
                                 defaults to the zero scalar (0).
- secret_prover_blind (**OPTIONAL**), a scalar value. If not supplied it
                                  defaults to zero "0".

Parameters:

- api_id, the interface identifier.

Outputs:

- nym_secrets, a vector of scalar values; or INVALID.

Deserialization:

1. L = length(messages)
2. M = length(blind_messages)
3. N = length(prover_nyms)
4. if N < 1, return INVALID


Procedure:

1. generators = BBS.create_generators(L + 1, api_id)
2. blind_generators = BBS.create_generators(M + N + 1, "BLIND_" || api_id)

3. signer_scalars = Blind.messages_to_scalars(messages, api_id)

4. blind_message_scalars = Blind.messages_to_scalars(blind_messages,
                    api_id)

5. Let proof_scalars be the concatenation of signer_scalars,
   the single-element vector (secret_prover_blind,), and
   blind_message_scalars, in that order.

6. nym_secrets = prover_nyms.copy()
// The following addition is in the scalar field
7. nym_secrets[-1] = prover_nyms[-1] + signer_nym_entropy
8. Append each scalar in nym_secrets to proof_scalars, in order.
9. combined_header = header || I2OSP(N, 8)
10. res = BBS.CoreVerify(PK,
                        signature,
                        generators.append(blind_generators),
                        combined_header,
                        proof_scalars, api_id)

11. if res is INVALID, return INVALID
12. return nym_secrets
```

## Proof Generation with Pseudonym

This section defines the `ProofGenWithNym` operations, for calculating a BBS proof with a pseudonym. The Blind BBS proof procedure is extended to include a zero-knowledge proof of correctness of the pseudonym value, i.e., that is correctly calculated using the (undisclosed) pseudonym secret (`nym_secrets`), and that is "bound" to the underlying BBS signature (i.e., that the `nym_secrets` value is signed by the Signer).

Validating the proof (see `ProofVerifyWithNym` defined in (#proof-verification-with-pseudonym)), guarantees authenticity and integrity of the header, presentation header and disclosed issuer_messages, knowledge of a valid BBS signature as well as correctness and ownership of the pseudonym.

To support pseudonyms, the `ProofGenWithNym` procedure takes the pseudonym secret `nym_secret`, as well as the context identifier `context_id`, which the pseudonym will be bounded to.

When this operation furnishes disclosed commitment values it will also return an additional bundle of information for use in external ZKPs [@Vision2025]. This *add_zkp_info* includes the committed message scalars and the random scalars, from these the disclosed commitments may be recomputed. The *add_zkp_info* should never be exposed, i.e., it is NOT to be sent to the verifier. The *add_zkp_info* structure has the following form:

```
add_zkp_info = {
  committed_message_scalars: (REQUIRED) Array of Scalars,
  commitment_rands: (REQUIRED) Array of Scalars
}
```

```
(proof, pseudonym, add_zkp_info) = ProofGenWithNym(PK,
                                     signature,
                                     header,
                                     ph,
                                     nym_secrets,
                                     context_id,
                                     issuer_messages,
                                     blind_messages,
                                     issuer_message_disclosures,
                                     blind_message_disclosures,
                                     secret_prover_blind)

Inputs:

- PK (**REQUIRED**), an octet string of the form outputted by the SkToPk
                 operation.
- signature (**REQUIRED**), an octet string of the form outputted by the
                        Sign operation.
- header (**OPTIONAL**), an octet string containing context and application
                     specific information. If not supplied, it defaults
                     to an empty string.
- ph (**OPTIONAL**), an octet string containing the presentation header. If
                 not supplied, it defaults to an empty string.
- nym_secrets (**REQUIRED**), the vector of nym secret scalars, known to
                          Prover.
- context_id (**REQUIRED**), an octet string.
- issuer_messages (OPTIONAL), a vector of objects of the form
                    {flag: string, value: octets}, with flag values in
                    the set ["HASH", "RAW"], and value the raw
                    individual message octets. If not supplied, it
                    defaults to the empty array "()".
- blind_messages (OPTIONAL), a vector of objects of the form
                    {flag: string, value: octets}, with flag values in
                    the set ["HASH", "RAW"], and value the raw
                    individual message octets. If not supplied, it
                    defaults to the empty array "()".
- issuer_message_disclosures (OPTIONAL), a vector of DISCLOSE, HIDE,
                            or COMMIT values. If omitted, it defaults
                            to one HIDE entry per message in
                            issuer_messages.
- blind_message_disclosures (OPTIONAL), a vector of DISCLOSE, HIDE,
                            or COMMIT values. If omitted, it defaults
                            to one HIDE entry per message in
                            blind_messages.
- secret_prover_blind (**OPTIONAL**), a scalar value. If not supplied it
                                  defaults to zero "0".


Parameters:

- api_id, the interface identifier.


Outputs:

- proof, an octet string; or INVALID.
- pseudonym, the cryptographic pseudonym, an element from the G1 group.
- add_zkp_info, a structure containing an array of committed message scalars
                used in committed disclosure, and the array of random scalars
                used to create the respective commitments.

Deserialization:

1. L = length(issuer_messages)
2. if length(issuer_message_disclosures) != L, return INVALID
3. M = length(blind_messages)
4. if length(blind_message_disclosures) != M, return INVALID
5. if any value in issuer_message_disclosures is not one of DISCLOSE,
   HIDE, or COMMIT, return INVALID
6. if any value in blind_message_disclosures is not one of DISCLOSE,
   HIDE, or COMMIT, return INVALID

7. let issuer_disclosed_indexes be the integers i in 0..L - 1 so
   that issuer_message_disclosures[i] = DISCLOSE, in
   ascending order.
8. let issuer_commitment_indexes be the integers i in 0..L - 1 so
   that issuer_message_disclosures[i] = COMMIT, in
   ascending order.
9. let blind_disclosed_indexes be the integers i in 0..M - 1 so
   that blind_message_disclosures[i] = DISCLOSE, in
   ascending order.
10. let blind_commitment_indexes be the integers i in 0..M - 1 so
   that blind_message_disclosures[i] = COMMIT, in
   ascending order.
11. let N = length(nym_secrets)

Procedure:

1. generators = BBS.create_generators(L + 1, api_id)
2. blind_generators = BBS.create_generators(M + N + 1, "BLIND_" || api_id)
3. issuer_scalars = Blind.messages_to_scalars(issuer_messages, api_id)
4. blind_scalars = Blind.messages_to_scalars(blind_messages, api_id)
5. Let proof_scalars be the concatenation of issuer_scalars,
   the single-element vector (secret_prover_blind,), blind_scalars,
   and nym_secrets, in that order.

6. proof_disclosed_indexes = [] // empty array
7. proof_commitment_indexes = [] // empty array

8.  for (i = 0, i < length(issuer_disclosed_indexes), i++)
      proof_disclosed_indexes.append(issuer_disclosed_indexes[i])

9. for (i = 0, i < length(blind_disclosed_indexes), i++)
      proof_disclosed_indexes.append(blind_disclosed_indexes[i] + L + 1)

10.  for (i = 0, i < length(issuer_commitment_indexes), i++)
      proof_commitment_indexes.append(issuer_commitment_indexes[i])

11. for (i = 0, i < length(blind_commitment_indexes), i++)
      proof_commitment_indexes.append(blind_commitment_indexes[i] + L + 1)
// Note that in the above no nym_secrets are disclosed or committed

12. [proof, pseudonym, add_zkp_info] = CoreProofGenWithNym(PK,
                      signature,
                      generators.append(blind_generators),
                      header,
                      ph,
                      context_id,
                      proof_scalars,
                      proof_disclosed_indexes,
                      proof_commitment_indexes,
                      length(nym_secrets),
                      api_id)
13. return [proof, pseudonym, add_zkp_info]
```

## Proof Verification with Pseudonym

This operation validates a BBS proof with a pseudonym, given the Signer's public key (PK), the proof, the pseudonym, the context identifier that was used to create it, a header and presentation header, the disclosed messages and committed messages as well as the, the indexes those messages had in the original vectors of signed messages. Validating the proof also validates the correctness and ownership by the Prover of the received pseudonym.

```
result = ProofVerifyWithNym(PK,
                            proof,
                            header,
                            ph,
                            pseudonym,
                            context_id,
                            length_nym_secrets,
                            issuer_known_messages_no,
                            disclosed_messages,
                            message_disclosures)

Inputs:

- PK (REQUIRED), an octet string of the form outputted by the SkToPk
                 operation.
- proof (REQUIRED), an octet string of the form outputted by the
                    ProofGen operation.
- header (OPTIONAL), an optional octet string containing context and
                     application specific information. If not supplied,
                     it defaults to the empty octet string ("").
- ph (OPTIONAL), an octet string containing the presentation header. If
                 not supplied, it defaults to the empty octet
                 string ("").
- pseudonym (REQUIRED), the pseudonym (element of group G1).
- context_id (REQUIRED), an octet string.
- length_nym_secrets (**REQUIRED**), integer.
- issuer_known_messages_no (OPTIONAL), a non-negative integer. If not
                                       supplied, it defaults to 0.
- disclosed_messages (OPTIONAL), a vector of objects of the form
                    {flag: string, value: octets}, with flag values in
                    the set ["HASH", "RAW"], and value the raw
                    individual message octets. If not
                    supplied, it defaults to the empty array ("()").
- message_disclosures (OPTIONAL), a map between message indexes and one
                                   of the DISCLOSE, HIDE or COMMIT
                                   values. If not supplied, it defaults
                                   to the empty map "{}".

Parameters:

- api_id, the interface identifier.
- (octet_point_length, octet_scalar_length), defined by the ciphersuite.

Outputs:

- result, either VALID or INVALID.

Deserialization:

1. total_msgs_no = length(message_disclosures)
2. if issuer_known_messages_no > total_msgs_no, return INVALID
3. if length_nym_secrets < 1, return INVALID
4. if the keys of message_disclosures are not exactly the integers
   0..total_msgs_no - 1, return INVALID
5. if any value in message_disclosures is not one of DISCLOSE,
   HIDE, or COMMIT, return INVALID
6. let disclosed_indexes be the integers i in 0..total_msgs_no - 1 so
   that message_disclosures[i] = DISCLOSE, in
   ascending order.
7. let commitment_indexes be the integers i in 0..total_msgs_no - 1 so
   that message_disclosures[i] = COMMIT, in
   ascending order.
8. if length(disclosed_indexes) != length(disclosed_messages),
    return INVALID
9. let proof_index(i) be i if i < issuer_known_messages_no,
    and i + 1 otherwise.
10. proof_disclosed_indexes = (proof_index(i) for i in disclosed_indexes)
11. proof_commitment_indexes = (proof_index(i) for i in commitment_indexes)
12. N = length(proof_commitment_indexes)
13. U = total_msgs_no + 1 + length_nym_secrets
                                     - length(proof_disclosed_indexes)
14. if length(proof) != (3 + N) * octet_point_length
                        + (4 + U + N) * octet_scalar_length,
    return INVALID

// The exact length check above rejects a malformed proof before any
// generators are created.

Procedure:

1. generators = BBS.create_generators(
                                  issuer_known_messages_no + 1, api_id)
2. blind_generators = BBS.create_generators(
      total_msgs_no - issuer_known_messages_no + length_nym_secrets + 1,
      "BLIND_" || api_id)

3. message_scalars = Blind.messages_to_scalars(disclosed_messages, api_id)

4. result = CoreProofVerifyWithNym(PK,
                                    proof,
                                    pseudonym,
                                    context_id,
                                    length_nym_secrets,
                                    generators.append(blind_generators),
                                    header,
                                    ph,
                                    message_scalars,
                                    proof_disclosed_indexes,
                                    proof_commitment_indexes,
                                    api_id)
5. return result
```

# Core Operations

Sigma notation and operations follow (#sigma-protocol-operations). Both core operations use the tag and ciphersuite of (#nym-fiat-shamir), and the commitment extension defined by [@!I-D.irtf-cfrg-bbs-blind-signatures].

## Proof Relation {#nym-proof-relation}

The presentation relation `BbsProofWithPseudonym` is the AND composition of `BbsProofWithCommitments` from [@!I-D.irtf-cfrg-bbs-blind-signatures] followed by the following relation, using the composition convention in the section "Specifying the relation" of [@!I-D.irtf-cfrg-sigma-protocols]:

```
Relation PseudonymDerivation(z, OP, Pseudonym):
  Witness: n_0, ..., n_(V-1)
  Equations:
    Pseudonym = n_0 * OP + z * n_1 * OP + ...
                         + z^(V-1) * n_(V-1) * OP
```

The signed vector contains `L` scalars, including `secret_prover_blind`, and ends with `V = length_nym_secrets` pseudonym secrets. Of these `L` scalars, `R` are disclosed and `U = L-R` are hidden, with `1 <= V <= U`. The disclosed and commitment indexes **MUST** both lie in `[0, L-V)`. Identify `n_0, ..., n_(V-1)` with the base relation's last `V` hidden-message witnesses `m_j(U-V+1), ..., m_jU`, respectively. Thus `n_k = proof_scalars[L-V+k]`, and no extra witness is introduced.

The combined parameter list is that of `BbsProofWithCommitments` followed by `z, OP, Pseudonym`. Its element and witness orders are those of the base relation, with `OP` and `Pseudonym` appended to the elements. Its equations are those of the base relation, followed by the pseudonym equation. When there are no committed disclosures (`N = 0`), the base relation reduces to `BbsProof`. Together with the pairing check, this proves knowledge of a BBS signature and binds the pseudonym and any disclosed commitments to its signed messages.

## Fiat-Shamir Instantiation {#nym-fiat-shamir}

Both BBS ciphersuites use the **compact** NARG format and `sigma-proofs_Shake128_BLS12381` ciphersuite, including its `Group` codecs.

```
tag = I2OSP(length(api_id), 8) || api_id
      || "NYMPROOF_CMPT-with-sigma-proofs_Shake128_BLS12381-"
      || I2OSP(length(ph), 8) || ph
      || I2OSP(length(context_id), 8) || context_id
```

The proof encodes `(Abar, Bbar, D, C_1, ..., C_N)` followed by the NARG string, using `Blind.proof_to_octets`. Its length is `(3 + N) * octet_point_length + (4 + U + N) * octet_scalar_length` octets. The pseudonym is sent separately.

## Core Proof Generation {#core-proof-gen-nym}

```
[proof, pseudonym, add_zkp_info] = CoreProofGenWithNym(
                                     PK, signature, generators,
                                     header, ph, context_id, proof_scalars,
                                     disclosed_indexes,
                                     commitment_indexes,
                                     length_nym_secrets, api_id)

Inputs:

- PK (**REQUIRED**), an octet string of the form outputted by the SkToPk
                 operation.
- signature (**REQUIRED**), an octet string of the form outputted by the
                        Sign operation.
- generators (**REQUIRED**), vector of pseudo-random points in G1.
- header (OPTIONAL), an octet string containing context and application
                     specific information. If not supplied, it defaults
                     to the empty octet string ("").
- ph (OPTIONAL), an octet string containing the presentation_header. If
                 not supplied, it defaults to the empty octet
                 string ("").
- context_id (**REQUIRED**), an octet string identifying the pseudonym context.
- proof_scalars (OPTIONAL), a vector of signed scalars ending with the pseudonym secrets.
                       If not supplied, it defaults to the empty
                       array ("()").
- disclosed_indexes (OPTIONAL), vector of non-negative integers in
                                ascending order. Indexes of disclosed
                                signed scalars. If not supplied, it defaults
                                to the empty array ("()").
- commitment_indexes (OPTIONAL), vector of non-negative integers in
                                 ascending order. Indexes of committed
                                 signed scalars. If not supplied, it defaults
                                 to the empty array ("()").
- length_nym_secrets (**REQUIRED**), the number of trailing pseudonym secrets.
- api_id (OPTIONAL), an octet string. If not supplied it defaults to the
                     empty octet string ("").

Parameters:

- P1, fixed point of G1, defined by the ciphersuite.
- rng, a cryptographically secure random number generator.
- Y_0 and Y_1, fixed points of G1 computed as
  (Y_0, Y_1) = BBS.create_generators(2, "COM_DIS_" || api_id)

Outputs:

- proof, an octet string; or INVALID.
- pseudonym, a point in G1.
- add_zkp_info, a structure containing an array of committed message scalars
                used in committed disclosure, and the array of random scalars
                used to create the respective commitments.

Deserialization:

1. signature_result = BBS.octets_to_signature(signature)
2. if signature_result is INVALID, return INVALID
3. (A, e) = signature_result
4. L = length(proof_scalars)
5. if length(generators) != L + 1, return INVALID
6. (Q_1, G_1, ..., G_L) = generators
7. if commitment_indexes is not a strictly ascending list of integers
    in 0..L - 1, return INVALID
8. if disclosed_indexes is not a strictly ascending list of integers
    in 0..L - 1, return INVALID
9. if disclosed_indexes and commitment_indexes are not disjoint,
    return INVALID
10. N = length(commitment_indexes)
11. R = length(disclosed_indexes)
12. U = L - R
13. (i1, ..., iR) = disclosed_indexes
14. (c1, ..., cN) = commitment_indexes
15. (j1, ..., jU) = (0, 1, ..., L - 1) \ disclosed_indexes
16. V = length_nym_secrets
17. if V < 1 or V > U, return INVALID
18. if any i in disclosed_indexes or commitment_indexes has i >= L - V,
    return INVALID

Procedure:

1. combined_header = header || I2OSP(V, 8)
2. domain = BBS.calculate_domain(PK, (Q_1, G_1, ..., G_L),
                                                        combined_header, api_id)
3. B = P1 + domain * Q_1 + proof_scalars[0] * G_1 + ...
                                           + proof_scalars[L-1] * G_L
4. (r1, r2) = BBS.calculate_random_scalars(2)
5. if r2 == 0, return INVALID
6. r3 = r2^(-1) (mod r)
7. D = B * r2
8. Abar = A * (r1 * r2)
9. Bbar = D * r1 - Abar * e
10. for P in (Abar, Bbar, D),
                              if P == Identity_G1, return INVALID

11. (s_1, ..., s_N) = BBS.calculate_random_scalars(N)
12. for h in (1, ..., N):
      C_h = s_h * Y_0 + proof_scalars[c_h] * Y_1
      if C_h == Identity_G1, return INVALID
13. OP = hash_to_curve_g1(context_id, api_id)
14. z = BBS.hash_to_scalar(context_id, api_id || "VECT_NYM_SECRETS")
15. pseudonym = OP * (proof_scalars[L-V] + z * proof_scalars[L-V+1]
                             + ... + z^(V-1) * proof_scalars[L-1])
16. if pseudonym == Identity_G1 or pseudonym == BP1, return INVALID
17. instance = BbsProofWithPseudonym(
                    domain, proof_scalars[i1], ..., proof_scalars[iR],
                    P1, Q_1, G_(i1+1), ..., G_(iR+1),
                    G_(j1+1), ..., G_(jU+1),
                    Abar, Bbar, D, Y_0, Y_1, C_1, ..., C_N, z, OP, pseudonym),
                omitting Y_0 and Y_1 if N = 0
18. if ValidateInstance(instance) fails, return INVALID
19. witness = (e, r1, r3, proof_scalars[j1], ..., proof_scalars[jU],
                                                       s_1, ..., s_N)
20. narg_string = ProveCompact(tag, instance, witness, rng)
21. proof = Blind.proof_to_octets(Abar, Bbar, D, (C_1, ..., C_N), narg_string)
22. add_zkp_info = {committed_message_scalars:
                                   (proof_scalars[c1], ..., proof_scalars[cN]),
                    commitment_rands: (s_1, ..., s_N)}
23. return [proof, pseudonym, add_zkp_info]
```

## Core Proof Verification

```
result = CoreProofVerifyWithNym(PK, proof, pseudonym, context_id,
                         length_nym_secrets, generators, header, ph,
                         disclosed_messages, disclosed_indexes,
                         commitment_indexes, api_id)

Inputs:

- PK (**REQUIRED**), an octet string of the form outputted by the SkToPk
                 operation.
- proof (**REQUIRED**), an octet string of the form outputted by the
                        ProofGen operation.
- pseudonym (**REQUIRED**), a point in G1.
- context_id (**REQUIRED**), the pseudonym context as an octet string.
- length_nym_secrets (**REQUIRED**), the number of trailing pseudonym secrets.
- generators (**REQUIRED**), vector of pseudo-random points in G1.
- header (OPTIONAL), an optional octet string containing context and
                     application specific information. If not supplied,
                     it defaults to the empty octet string ("").
- ph (OPTIONAL), an octet string containing the presentation_header. If
                 not supplied, it defaults to the empty octet
                 string ("").
- disclosed_messages (OPTIONAL), a vector of scalars representing the
                                 messages. If not supplied, it defaults
                                 to the empty array ("()").
- disclosed_indexes (OPTIONAL), vector of non-negative integers in
                                ascending order. Indexes of disclosed
                                messages. If not supplied, it defaults
                                to the empty array ("()").
- commitment_indexes (OPTIONAL), vector of non-negative integers in
                                 ascending order. Indexes of committed
                                 messages. If not supplied, it defaults
                                 to the empty array ("()").
- api_id (OPTIONAL), an octet string. If not supplied it defaults to the
                     empty octet string ("").

Parameters:

- P1, fixed point of G1, defined by the ciphersuite.
- Y_0 and Y_1, fixed points of G1 computed as (Y_0, Y_1) = BBS.create_generators(2, "COM_DIS_" || api_id)
- BP2, fixed point of G2, defined by the ciphersuite.

Outputs:

- result, either VALID or INVALID.

Deserialization:

1. W = BBS.octets_to_pubkey(PK)
2. if W is INVALID, return INVALID
3. L = length(generators) - 1
4. if L < 0, return INVALID
5. (Q_1, G_1, ..., G_L) = generators
6. N = length(commitment_indexes)
7. R = length(disclosed_indexes)
8. if length(disclosed_messages) != R, return INVALID
9. if commitment_indexes is not a strictly ascending list of integers
    in 0..L - 1, return INVALID
10. if disclosed_indexes is not a strictly ascending list of integers
    in 0..L - 1, return INVALID
11. if disclosed_indexes and commitment_indexes are not disjoint,
    return INVALID
12. U = L - R
13. V = length_nym_secrets
14. if V < 1 or V > U, return INVALID
15. if any i in disclosed_indexes or commitment_indexes has i >= L - V,
    return INVALID
16. if pseudonym == Identity_G1 or pseudonym == BP1, return INVALID
17. (i1, ..., iR) = disclosed_indexes
18. (c1, ..., cN) = commitment_indexes
19. (j1, ..., jU) = (0, 1, ..., L - 1) \ disclosed_indexes
20. (msg_i1, ..., msg_iR) = disclosed_messages
21. proof_res = Blind.octets_to_proof(proof, U, N)
22. if proof_res is INVALID, return INVALID
23. (Abar, Bbar, D, commitments, narg_string) = proof_res
24. (C_1, ..., C_N) = commitments

Procedure:

1. combined_header = header || I2OSP(V, 8)
2. domain = BBS.calculate_domain(PK, (Q_1, G_1, ..., G_L),
                                                        combined_header, api_id)
3. OP = hash_to_curve_g1(context_id, api_id)
4. z = BBS.hash_to_scalar(context_id, api_id || "VECT_NYM_SECRETS")
5. instance = BbsProofWithPseudonym(
                    domain, msg_i1, ..., msg_iR,
                    P1, Q_1, G_(i1+1), ..., G_(iR+1),
                    G_(j1+1), ..., G_(jU+1),
                    Abar, Bbar, D, Y_0, Y_1, C_1, ..., C_N, z, OP, pseudonym),
                omitting Y_0 and Y_1 if N = 0
6. if ValidateInstance(instance) fails, return INVALID
7. if VerifyCompact(tag, instance, narg_string) fails or is false,
                                                     return INVALID
8. if e(Abar, W) * e(Bbar, -BP2) != Identity_GT, return INVALID
9. return VALID
```

# Privacy Considerations

## Limited Everlasting Unlinkability

BBS pseudonyms are computationally unlinkable under the assumption of the hardness of the discrete log problem. In the presence of a Cryptographically Relevant Quantum Computer (CRQC) BBS pseudonyms can provide "limited" everlasting unlinkability. This is similar to how BBS proofs provide everlasting unlinkability in the presence of a CRQC.

Let `N` be the length of the secret `prover_nyms` vector, let `M` be the number of pseudonyms gathered from colluding verifiers each possessing a unique `context_id`. In the presence of a CRQC if `N > M` the pseudonyms will be unlinkable. In other words, as long as the *Prover* does not generate (different) pseudonyms for more than `N` unique context identifiers (i.e., `N` different `context_id` values, for example, for `N` different Verifiers), unlinkability of the pseudonyms will hold, even in the presence of a CRQC.

# Security Considerations

## Preventing Impersonation Attacks

Assuming an honest issuer, to prevent impersonation attacks by a malicious prover that has obtained the `prover_nyms` from another prover, the issuer **SHOULD** use a different `signer_nym_entropy` for each different prover that it provides a pseudonym backed signature.

## Preventing Sybil Attacks

Assuming an honest issuer, to prevent sybil attacks by a malicious prover, we require that the prover use the same set of nym_secrets in computing pseudonyms. In particular, the prover declares the length of the prover_nyms/nym_secrets vectors, N, in their commitment with proof and this value gets bound to the signature from the issuer. In verifying the proof of the pseudonym the verifier will be checking that the N values of the nym_secrets vector was actually used in the computation.

# Ciphersuites

This document does not define new BBS ciphersuites. It uses the two ciphersuites defined in [@!I-D.irtf-cfrg-bbs-blind-signatures], `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_SIGMA-SHAKE128_` and `BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_SIGMA-SHAKE128_`. Both use the `sigma-proofs_Shake128_BLS12381` Sigma ciphersuite (see (#sigma-protocol-operations)), so implementations of the `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_SIGMA-SHAKE128_` ciphersuite also need SHAKE128.

# Test Vectors

Messages are `[flag, value]` pairs with `HASH` or `RAW` flags and hex-encoded values. Disclosures are `DISCLOSE`, `HIDE`, or `COMMIT`.

The signature randomizers (`r1`, `r2`), issuance blinding factor, and committed-disclosure blinding scalars retain the mocked BBS randomness determined by the supplied seed and dst. Sigma proof nonces instead use the seeded test PRNG of [@!I-D.irtf-cfrg-sigma-protocols], initialized with the per-vector `nonceTag` below. The nonce order is the combined relation's witness order. For issuance, `s_tilde` is first, followed by `m_tildes`. For presentations, the order is `e_Tilde`, `r1_Tilde`, `r3_Tilde`, the hidden-message nonces, and the committed-disclosure blinding nonces.

To replay the retained BBS randomness, the test harness makes one call to the BBS mocked sampler with the recorded `count`, `SEED`, and `DST`; it does not restart the mocked sampler for each sampling call in the production algorithm. For a presentation this legacy batch contains `5 + U + 2*N` scalars: use entries `0` and `1` for `r1` and `r2`, and entries `[5+U, 5+U+N)` for `s_1, ..., s_N`. For issuance, the legacy batch contains `M + 2` scalars, where `M` includes all committed message scalars and any prover pseudonym secrets; use entry `0` as `secret_prover_blind`. The other legacy entries are unused. All Sigma nonces are drawn from the separate `nonceTag` stream. This adapter applies only to deterministic test-vector generation.

## BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_SIGMA-SHAKE128_

### Generators

```
api_id = {{ $generatorFixtures.bls12-381-sha-256.generators.api_id }}

P1 = {{ $generatorFixtures.bls12-381-sha-256.generators.P1 }}
Q1 = {{ $generatorFixtures.bls12-381-sha-256.generators.Q1 }}

Generators = {

H_0 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[0] }}
H_1 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[1] }}
H_2 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[2] }}
H_3 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[3] }}
H_4 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[4] }}
H_5 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[5] }}
H_6 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[6] }}
H_7 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[7] }}
H_8 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[8] }}
H_9 = {{ $generatorFixtures.bls12-381-sha-256.generators.MsgGenerators[9] }}

}
```

### Blind Generators

```
api_id = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.api_id }}

P1 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.P1 }}
Q1 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.Q1 }}

Blind Generators = {

J_0 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.MsgGenerators[0] }}
J_1 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.MsgGenerators[1] }}
J_2 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.MsgGenerators[2] }}
J_3 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.MsgGenerators[3] }}
J_4 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.MsgGenerators[4] }}
J_5 = {{ $generatorFixtures.bls12-381-sha-256.blindGenerators.MsgGenerators[5] }}

}
```

### Committed Disclosure Generators

```
api_id = {{ $generatorFixtures.bls12-381-sha-256.commitmentGenerators.api_id }}

Y_0 = {{ $generatorFixtures.bls12-381-sha-256.commitmentGenerators.Y_0 }}
Y_1 = {{ $generatorFixtures.bls12-381-sha-256.commitmentGenerators.Y_1 }}
```

### Commitment with Nym

Mocked random scalar parameters

```
seed = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.mockRngParameters.SEED }}
dst = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.mockRngParameters.commit.DST }}
```

#### {{ # $commitmentFixtures.bls12-381-sha-256.nymCommit001.caseName }}

```
Commitment Label: nymCommit001

blindMessages = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit001.commitmentWithProof }}
```

#### {{ # $commitmentFixtures.bls12-381-sha-256.nymCommit002.caseName }}

```
Commitment Label: nymCommit002

blindMessages = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit002.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit002.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit002.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit002.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit002.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit002.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit002.commitmentWithProof }}
```

#### {{ # $commitmentFixtures.bls12-381-sha-256.nymCommit003.caseName }}

```
Commitment Label: nymCommit003

blindMessages = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit003.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit003.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit003.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit003.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit003.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit003.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit003.commitmentWithProof }}
```

#### {{ # $commitmentFixtures.bls12-381-sha-256.nymCommit004.caseName }}

```
Commitment Label: nymCommit004

blindMessages = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit004.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit004.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit004.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit004.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit004.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit004.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-sha-256.nymCommit004.commitmentWithProof }}
```

### Signature with Nym

In a signature test vector, the Commitment Label names the Commitment
with Nym test vector whose `commitmentWithProof` (with its
`proverBlind`) the signature uses. The last signature test vector
instead computes its own commitment, with the mocked random scalar
parameters of the Commitment with Nym test vectors and the `nonceTag`
shown.

#### {{ # $signatureFixtures.bls12-381-sha-256.nymSignature001.caseName }}

```
Signature Label: nymSignature001

secretKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.header }}
messages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.proverBlind }}
Commitment Label: nymCommit001
commitmentWithProof = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.trace.B }}
domain = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-sha-256.nymSignature001.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-sha-256.nymSignature002.caseName }}

```
Signature Label: nymSignature002

secretKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.header }}
messages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.proverBlind }}
Commitment Label: nymCommit002
commitmentWithProof = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.trace.B }}
domain = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-sha-256.nymSignature002.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-sha-256.nymSignature003.caseName }}

```
Signature Label: nymSignature003

secretKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.header }}
messages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.proverBlind }}
Commitment Label: nymCommit001
commitmentWithProof = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.trace.B }}
domain = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-sha-256.nymSignature003.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-sha-256.nymSignature004.caseName }}

```
Signature Label: nymSignature004

secretKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.header }}
messages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.proverBlind }}
Commitment Label: nymCommit002
commitmentWithProof = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.trace.B }}
domain = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-sha-256.nymSignature004.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-sha-256.nymSignature005.caseName }}

```
Signature Label: nymSignature005

secretKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.header }}
messages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.proverBlind }}
Commitment Label: nymCommit003
commitmentWithProof = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.trace.B }}
domain = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-sha-256.nymSignature005.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-sha-256.nymSignature006.caseName }}

```
Signature Label: nymSignature006

secretKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.header }}
messages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.proverBlind }}
Commitment Label: nymCommit004
commitmentWithProof = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.trace.B }}
domain = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-sha-256.nymSignature006.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-sha-256.nymSignature007.caseName }}

```
Signature Label: nymSignature007

secretKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.header }}
messages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.proverBlind }}
nonceTag = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.trace.B }}
domain = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-sha-256.nymSignature007.nym_secrets }}
```

### Proof with Pseudonym

Mocked random scalar parameters

```
seed = {{ $proofFixtures.bls12-381-sha-256.nymProof001.mockRngParameters.SEED }}
dst = {{ $proofFixtures.bls12-381-sha-256.nymProof001.mockRngParameters.proof.DST }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof001.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof001.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof001.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof001.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof001.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof001.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof001.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof001.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof001.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof001.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof001.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof001.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof001.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof002.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof002.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof002.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof002.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof002.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof002.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof002.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof002.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof002.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof002.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof002.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof002.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof002.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof003.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof003.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof003.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof003.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof003.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof003.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof003.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof003.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof003.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof003.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof003.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof003.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof003.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof004.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof004.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof004.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof004.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof004.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof004.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof004.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof004.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof004.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof004.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof004.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof004.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof004.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof005.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof005.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof005.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof005.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof005.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof005.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof005.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof005.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof005.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof005.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof005.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof005.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof005.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof006.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof006.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof006.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof006.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof006.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof006.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof006.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof006.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof006.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof006.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof006.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof006.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof006.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof007.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof007.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof007.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof007.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof007.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof007.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof007.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof007.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof007.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof007.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof007.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof007.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof007.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof008.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof008.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof008.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof008.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof008.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof008.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof008.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof008.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof008.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-sha-256.nymProof008.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof008.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof008.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof008.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof008.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof008.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof009.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof009.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof009.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof009.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof009.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof009.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof009.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof009.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof009.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-sha-256.nymProof009.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof009.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof009.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof009.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof009.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof009.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof010.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof010.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof010.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof010.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof010.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof010.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof010.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof010.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof010.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-sha-256.nymProof010.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof010.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof010.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof010.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof010.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof010.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof011.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof011.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof011.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof011.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof011.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof011.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof011.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof011.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof011.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-sha-256.nymProof011.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof011.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof011.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof011.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof011.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof011.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof101.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof101.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof101.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof101.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof101.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof101.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof101.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof101.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof101.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof101.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof101.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof101.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof101.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof102.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof102.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof102.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof102.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof102.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof102.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof102.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof102.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof102.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof102.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof102.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof102.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof102.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof103.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof103.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof103.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof103.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof103.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof103.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof103.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof103.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof103.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof103.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof103.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof103.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof103.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof104.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof104.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof104.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof104.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof104.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof104.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof104.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof104.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.challenge }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof104.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof104.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof104.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof104.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof104.proof }}
```

#### {{ # $proofFixtures.bls12-381-sha-256.nymProof105.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-sha-256.nymProof105.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-sha-256.nymProof105.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-sha-256.nymProof105.header }}
presentationHeader = {{ $proofFixtures.bls12-381-sha-256.nymProof105.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-sha-256.nymProof105.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof105.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-sha-256.nymProof105.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.D }}
T1 = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-sha-256.nymProof105.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-sha-256.nymProof105.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-sha-256.nymProof105.L }}

OP = {{ $proofFixtures.bls12-381-sha-256.nymProof105.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-sha-256.nymProof105.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-sha-256.nymProof105.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-sha-256.nymProof105.proof }}
```

## BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_SIGMA-SHAKE128_

### Generators

```
api_id = {{ $generatorFixtures.bls12-381-shake-256.generators.api_id }}

P1 = {{ $generatorFixtures.bls12-381-shake-256.generators.P1 }}
Q1 = {{ $generatorFixtures.bls12-381-shake-256.generators.Q1 }}

Generators = {

H_0 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[0] }}
H_1 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[1] }}
H_2 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[2] }}
H_3 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[3] }}
H_4 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[4] }}
H_5 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[5] }}
H_6 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[6] }}
H_7 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[7] }}
H_8 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[8] }}
H_9 = {{ $generatorFixtures.bls12-381-shake-256.generators.MsgGenerators[9] }}

}
```

### Blind Generators

```
api_id = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.api_id }}

P1 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.P1 }}
Q1 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.Q1 }}

Blind Generators = {

J_0 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.MsgGenerators[0] }}
J_1 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.MsgGenerators[1] }}
J_2 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.MsgGenerators[2] }}
J_3 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.MsgGenerators[3] }}
J_4 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.MsgGenerators[4] }}
J_5 = {{ $generatorFixtures.bls12-381-shake-256.blindGenerators.MsgGenerators[5] }}

}
```

### Committed Disclosure Generators

```
api_id = {{ $generatorFixtures.bls12-381-shake-256.commitmentGenerators.api_id }}

Y_0 = {{ $generatorFixtures.bls12-381-shake-256.commitmentGenerators.Y_0 }}
Y_1 = {{ $generatorFixtures.bls12-381-shake-256.commitmentGenerators.Y_1 }}
```

### Commitment with Nym

Mocked random scalar parameters

```
seed = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.mockRngParameters.SEED }}
dst = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.mockRngParameters.commit.DST }}
```

#### {{ # $commitmentFixtures.bls12-381-shake-256.nymCommit001.caseName }}

```
Commitment Label: nymCommit001

blindMessages = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit001.commitmentWithProof }}
```

#### {{ # $commitmentFixtures.bls12-381-shake-256.nymCommit002.caseName }}

```
Commitment Label: nymCommit002

blindMessages = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit002.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit002.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit002.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit002.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit002.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit002.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit002.commitmentWithProof }}
```

#### {{ # $commitmentFixtures.bls12-381-shake-256.nymCommit003.caseName }}

```
Commitment Label: nymCommit003

blindMessages = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit003.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit003.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit003.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit003.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit003.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit003.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit003.commitmentWithProof }}
```

#### {{ # $commitmentFixtures.bls12-381-shake-256.nymCommit004.caseName }}

```
Commitment Label: nymCommit004

blindMessages = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit004.blindMessages }}
proverNyms = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit004.proverNyms }}
proverBlind = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit004.proverBlind }}

Trace:

s_tilde = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit004.trace.random_scalars.s_tilde }}
m_tildes = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit004.trace.random_scalars.m_tildes }}

nonceTag = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit004.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $commitmentFixtures.bls12-381-shake-256.nymCommit004.commitmentWithProof }}
```

### Signature with Nym

In a signature test vector, the Commitment Label names the Commitment
with Nym test vector whose `commitmentWithProof` (with its
`proverBlind`) the signature uses. The last signature test vector
instead computes its own commitment, with the mocked random scalar
parameters of the Commitment with Nym test vectors and the `nonceTag`
shown.

#### {{ # $signatureFixtures.bls12-381-shake-256.nymSignature001.caseName }}

```
Signature Label: nymSignature001

secretKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.header }}
messages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.proverBlind }}
Commitment Label: nymCommit001
commitmentWithProof = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.trace.B }}
domain = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-shake-256.nymSignature001.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-shake-256.nymSignature002.caseName }}

```
Signature Label: nymSignature002

secretKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.header }}
messages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.proverBlind }}
Commitment Label: nymCommit002
commitmentWithProof = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.trace.B }}
domain = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-shake-256.nymSignature002.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-shake-256.nymSignature003.caseName }}

```
Signature Label: nymSignature003

secretKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.header }}
messages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.proverBlind }}
Commitment Label: nymCommit001
commitmentWithProof = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.trace.B }}
domain = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-shake-256.nymSignature003.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-shake-256.nymSignature004.caseName }}

```
Signature Label: nymSignature004

secretKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.header }}
messages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.proverBlind }}
Commitment Label: nymCommit002
commitmentWithProof = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.trace.B }}
domain = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-shake-256.nymSignature004.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-shake-256.nymSignature005.caseName }}

```
Signature Label: nymSignature005

secretKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.header }}
messages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.proverBlind }}
Commitment Label: nymCommit003
commitmentWithProof = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.trace.B }}
domain = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-shake-256.nymSignature005.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-shake-256.nymSignature006.caseName }}

```
Signature Label: nymSignature006

secretKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.header }}
messages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.proverBlind }}
Commitment Label: nymCommit004
commitmentWithProof = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.trace.B }}
domain = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-shake-256.nymSignature006.nym_secrets }}
```

#### {{ # $signatureFixtures.bls12-381-shake-256.nymSignature007.caseName }}

```
Signature Label: nymSignature007

secretKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.signerKeyPair.secretKey }}
publicKey = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.signerKeyPair.publicKey }}

header = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.header }}
messages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.messages }}
blindMessages = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.blindMessages }}

proverNyms = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.proverNyms }}
proverBlind = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.proverBlind }}
nonceTag = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.mockRngParameters.commit.nonceTag }}
commitmentWithProof = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.commitmentWithProof }}

signer_nym_entropy = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.signer_nym_entropy }}

Trace:

B = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.trace.B }}
domain = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.trace.domain }}

signature = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.signature }}
nym_secrets = {{ $signatureFixtures.bls12-381-shake-256.nymSignature007.nym_secrets }}
```

### Proof with Pseudonym

Mocked random scalar parameters

```
seed = {{ $proofFixtures.bls12-381-shake-256.nymProof001.mockRngParameters.SEED }}
dst = {{ $proofFixtures.bls12-381-shake-256.nymProof001.mockRngParameters.proof.DST }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof001.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof001.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof001.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof001.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof001.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof001.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof001.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof001.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof001.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof001.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof001.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof001.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof001.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof002.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof002.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof002.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof002.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof002.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof002.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof002.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof002.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof002.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof002.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof002.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof002.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof002.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof003.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof003.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof003.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof003.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof003.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof003.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof003.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof003.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof003.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof003.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof003.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof003.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof003.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof004.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof004.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof004.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof004.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof004.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof004.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof004.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof004.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof004.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof004.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof004.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof004.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof004.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof005.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof005.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof005.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof005.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof005.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof005.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof005.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof005.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof005.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof005.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof005.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof005.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof005.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof006.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof006.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof006.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof006.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof006.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof006.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof006.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof006.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof006.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof006.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof006.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof006.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof006.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof007.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof007.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof007.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof007.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof007.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof007.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof007.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof007.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof007.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof007.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof007.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof007.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof007.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof008.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof008.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof008.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof008.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof008.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof008.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof008.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof008.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof008.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-shake-256.nymProof008.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof008.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof008.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof008.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof008.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof008.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof009.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof009.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof009.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof009.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof009.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof009.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof009.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof009.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof009.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-shake-256.nymProof009.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof009.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof009.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof009.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof009.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof009.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof010.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof010.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof010.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof010.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof010.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof010.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof010.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof010.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof010.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-shake-256.nymProof010.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof010.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof010.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof010.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof010.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof010.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof011.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof011.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof011.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof011.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof011.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof011.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof011.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof011.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof011.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-shake-256.nymProof011.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof011.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof011.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof011.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof011.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof011.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof101.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof101.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof101.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof101.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof101.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof101.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof101.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof101.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof101.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof101.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof101.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof101.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof101.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof102.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof102.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof102.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof102.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof102.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof102.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof102.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof102.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof102.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof102.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof102.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof102.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof102.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof103.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof103.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof103.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof103.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof103.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof103.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof103.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof103.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof103.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof103.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof103.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof103.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof103.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof104.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof104.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof104.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof104.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof104.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof104.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof104.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof104.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.randomScalars.m_tilde_scalars }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.T2 }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.challenge }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof104.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof104.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof104.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof104.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof104.proof }}
```

#### {{ # $proofFixtures.bls12-381-shake-256.nymProof105.caseName }}

```
Based on signature: {{ $proofFixtures.bls12-381-shake-256.nymProof105.signatureFile }}
signerPublicKey = {{ $proofFixtures.bls12-381-shake-256.nymProof105.signerPublicKey }}

header = {{ $proofFixtures.bls12-381-shake-256.nymProof105.header }}
presentationHeader = {{ $proofFixtures.bls12-381-shake-256.nymProof105.presentationHeader }}
context_id = {{ $proofFixtures.bls12-381-shake-256.nymProof105.context_id }}

messageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof105.messageDisclosures }}
blindMessageDisclosures = {{ $proofFixtures.bls12-381-shake-256.nymProof105.blindMessageDisclosures }}

Trace:

random_scalars:

r1 = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.r1 }}
r2 = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.r2 }}
e_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.e_Tilde }}
r1_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.r1_Tilde }}
r3_tilde = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.r3_Tilde }}
m_tilde_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.m_tilde_scalars }}
s_i = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.s_i }}
s_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.randomScalars.s_tilde_i }}

Abar = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.Abar }}
Bbar = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.Bbar }}
D = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.D }}
T1 = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.T1 }}
T2 = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.T2 }}
C_i = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.C_i }}
C_tilde_i = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.C_tilde_i }}
Ut = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.Ut }}

domain = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.domain }}
challenge = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.challenge }}

add_zkp_info:

committed_message_scalars = {{ $proofFixtures.bls12-381-shake-256.nymProof105.add_zkp_info.committed_message_scalars }}
commitment_rands = {{ $proofFixtures.bls12-381-shake-256.nymProof105.add_zkp_info.commitment_rands }}

L = {{ $proofFixtures.bls12-381-shake-256.nymProof105.L }}

OP = {{ $proofFixtures.bls12-381-shake-256.nymProof105.trace.OP }}
pseudonym = {{ $proofFixtures.bls12-381-shake-256.nymProof105.pseudonym }}
nonceTag = {{ $proofFixtures.bls12-381-shake-256.nymProof105.mockRngParameters.proof.nonceTag }}
proof = {{ $proofFixtures.bls12-381-shake-256.nymProof105.proof }}
```

# IANA Considerations

This document has no IANA actions.


{backmatter}

# Acknowledgments

The authors would like to thank Michele Orrù for moving the pseudonym proof of this document to the Sigma protocols of [@!I-D.irtf-cfrg-sigma-protocols], and for the accompanying specification fixes and test vectors.

# Document History

-00

* Initial Version

-01

* Editorial updates
* First set of test vectors

-02

* Added n-use unlinkable pseudonyms against a CRPQC based on polynomial
  commitments
* Updated test vectors

-03

* Spelling and BCP14 editorial fixes.
* Add note about potential update for "committed disclosure" functionality.

-04

* Update to align with Blind BBS and support committed disclosure functionality.
* Update and add test vectors.
* Editorial fixes and improvements.

-05

* Update cross references to other BBS documents.

-06

* Use compact Sigma proofs ([@!I-D.irtf-cfrg-sigma-protocols]) for the pseudonym proof, composing the pseudonym relation with the Blind BBS presentation relation.
* Add a section on the Sigma protocol and Fiat-Shamir operations used, referring to Blind BBS.
* Make api_id use consistent, and standardize and bind the number of nym secrets.
* Pass commitment inputs in Blind BBS order, and specify flat scalar vectors and the domain separation of the pseudonym calculation.
* Require at least one committed nym secret at issuance, and default omitted disclosure vectors to HIDE.
* ProofVerifyWithNym checks the exact proof length.
* Update references to the BBS, Blind BBS and hash-to-curve documents.
* Update all test vectors for the Sigma proofs; show OP, and the commitment each signature test vector uses.
* Editorial fixes.

-07

* Use the two ciphersuites defined in [@!I-D.irtf-cfrg-bbs-blind-signatures], `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_SIGMA-SHAKE128_` and `BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_SIGMA-SHAKE128_`, instead of the ciphersuites of [@!I-D.irtf-cfrg-bbs-signatures].
* Regenerate all test vectors for those ciphersuites.


<reference anchor="BBS04" target="https://link.springer.com/chapter/10.1007/978-3-540-28628-8_3">
 <front>
   <title>Short Group Signatures</title>
   <author initials="D." surname="Boneh" fullname="Dan Boneh">
    </author>
    <author initials="X." surname="Boyen" fullname="Xavier Boyen">
    </author>
    <author initials="H." surname="Shacham" fullname="Hovav Scacham">
    </author>
    <date year="2004"/>
 </front>
 <seriesInfo name="In" value="Advances in Cryptology"/>
 <seriesInfo name="pages" value="41-55"/>
</reference>

<reference anchor="DRBG" target="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf">
 <front>
   <title>Recommendation for Random Number Generation Using Deterministic Random Bit Generators</title>
   <author><organization>NIST</organization></author>
 </front>
</reference>

<reference anchor="Chaum85" target="https://dl.acm.org/doi/pdf/10.1145/4372.4373">
 <front>
   <title>Security without identification: transaction systems to make big brother obsolete</title>
   <author initials="D." surname="Chaum" fullname="David Chaum">
    </author>
    <date year="1985"/>
 </front>
 <seriesInfo name="In" value="Commun. ACM"/>
 <seriesInfo name="vol" value="10" />
 <seriesInfo name="pages" value="1030-1044"/>
</reference>

<reference anchor="Lys00" target="https://link.springer.com/chapter/10.1007/3-540-46513-8_14">
 <front>
   <title>Pseudonym Systems</title>
   <author initials="A." surname="Lysyanskaya" fullname="Anna Lysyanskaya">
    </author>
    <author initials="R. L." surname="Rivest" fullname="Ronald L. Rivest">
    </author>
    <author initials="A." surname="Sahai" fullname="Amit Sahai">
    </author>
    <author initials="S." surname="Wolf" fullname="Stefan Wolf">
    </author>
    <date year="2000"/>
 </front>
 <seriesInfo name="In" value="Selected Areas in Cryptography"/>
 <seriesInfo name="vol" value="1758" />
 <seriesInfo name="pages" value="184-199"/>
</reference>

<reference anchor="ABC14" target="https://abc4trust.eu/download/Deliverable_D2.2.pdf.">
 <front>
   <title>D2.2 - Architecture for Attribute-based Credential Technologies - Final Version,</title>
   <author initials="P." surname="Bichsel" fullname="P. Pichsel">
    </author>
    <author initials="et al">
    </author>
     <date year="2014"/>
 </front>
</reference>
<reference anchor="Vision2025" target="https://eprint.iacr.org/2025/1981">
  <front>
  <title>Vision: A Modular Framework for Anonymous Credential Systems</title>
  <author surname="Lehmann" fullname="Anja Lehmann" />
  <author surname="Sidorenko" fullname="Andrey Sidorenko" />
  <author surname="Zacharakis" fullname="Alexandros Zacharakis" />
  <date year="2025" />
  </front>
</reference>
