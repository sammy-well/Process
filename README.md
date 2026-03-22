# Process — Industrial Manufacturing IP Vault

A Clarity smart contract deployed on the Stacks blockchain for registering, versioning, locking, and licensing proprietary industrial manufacturing processes. Owners can store hashed references to production techniques, tooling configurations, and process optimizations on-chain, control access through a granular permission model, and collect royalties from licensees.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
  - [Constants](#constants)
  - [Data Variables](#data-variables)
  - [Data Maps](#data-maps)
- [Contract Functions](#contract-functions)
  - [Vault Administration](#vault-administration)
  - [Process Registration](#process-registration)
  - [Process Updates](#process-updates)
  - [Locking](#locking)
  - [Ownership Transfer](#ownership-transfer)
  - [Operator Management](#operator-management)
  - [License Management](#license-management)
  - [Deactivation and Reactivation](#deactivation-and-reactivation)
  - [Read-Only Functions](#read-only-functions)
- [Error Codes](#error-codes)
- [Installation](#installation)
- [Testing](#testing)
- [Deployment](#deployment)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Overview

Process is an on-chain intellectual property vault for industrial manufacturing organizations. Rather than storing raw process content on-chain, the contract stores SHA-256 content hashes that serve as cryptographic fingerprints of off-chain documents. This approach provides tamper-evident provenance without exposing proprietary information publicly.

Key capabilities:

- Register manufacturing processes with category and confidentiality classification
- Maintain a full version history of process updates
- Apply soft or hard immutability locks to finalized processes
- Grant, revoke, and monetize access through a structured license system
- Delegate management authority to per-process operators and global admins
- Emit a complete on-chain audit trail for every sensitive operation

---

## Features

**Confidentiality Levels**
Processes are classified as Public, Internal, Confidential, or Secret. Only public processes are readable by unauthenticated callers; all other levels require ownership, operator status, a global admin role, or a valid active license.

**Process Categories**
Five categories organize the vault: Production (`u1`), Tooling (`u2`), Optimization (`u3`), Quality (`u4`), and Safety (`u5`).

**Version History**
Every content update increments the version counter and stores the new content hash alongside a human-readable change summary and parent version reference. Up to 50 versions are supported per process.

**Two-Tier Locking**
- Soft lock: prevents third-party modifications; the owner retains the ability to update or remove the lock
- Hard lock: permanently freezes the process record — no content changes, metadata updates, ownership transfers, or license modifications are permitted after hard locking

**Royalty and Licensing**
Owners set a royalty rate in basis points (0–10000 representing 0–100%). Three license types are supported: View (`u1`), Use (`u2`), and Sublicense (`u3`). Licenses can be time-bounded (block-based expiry) or perpetual. A self-service `pay-access-royalty` endpoint lets callers acquire a Use license by paying the computed royalty directly on-chain.

**Operator Delegation**
Owners can authorize per-process operators who can update content but cannot transfer ownership or lock/unlock the process. A contract-level global operator tier is also available for administrative delegation.

**Audit Log**
Every mutating action records an entry in the on-chain audit log containing the action type, actor address, block height, and a detail hash. Entries are indexed per process and are permanently readable.

---

## Architecture

### Constants

| Constant | Value | Purpose |
|---|---|---|
| `CONTRACT-OWNER` | `tx-sender` at deploy | Immutable contract administrator |
| `CATEGORY-PRODUCTION` | `u1` | Production process category |
| `CATEGORY-TOOLING` | `u2` | Tooling configuration category |
| `CATEGORY-OPTIMIZATION` | `u3` | Process optimization category |
| `CATEGORY-QUALITY` | `u4` | Quality control category |
| `CATEGORY-SAFETY` | `u5` | Safety procedure category |
| `LEVEL-PUBLIC` | `u1` | Visible to any caller |
| `LEVEL-INTERNAL` | `u2` | Visible to authorized parties only |
| `LEVEL-CONFIDENTIAL` | `u3` | Visible to authorized parties only |
| `LEVEL-SECRET` | `u4` | Visible to authorized parties only |
| `LOCK-NONE` | `u0` | No lock applied |
| `LOCK-SOFT` | `u1` | Owner-reversible lock |
| `LOCK-HARD` | `u2` | Permanent immutability lock |
| `LICENSE-VIEW` | `u1` | Read-only license |
| `LICENSE-USE` | `u2` | Use rights license |
| `LICENSE-SUBLICENSE` | `u3` | Sublicensing rights |
| `MAX-VERSIONS` | `u50` | Maximum version entries per process |
| `MAX-ROYALTY-BPS` | `u10000` | Maximum royalty rate (100%) |
| `BLOCKS-PER-DAY` | `u144` | Approximate Stacks blocks per day |

### Data Variables

| Variable | Type | Description |
|---|---|---|
| `next-process-id` | `uint` | Auto-incrementing process ID counter |
| `next-license-id` | `uint` | Auto-incrementing license ID counter |
| `vault-active` | `bool` | Global kill switch for new registrations |
| `total-processes` | `uint` | Cumulative count of registered processes |
| `total-licenses-issued` | `uint` | Cumulative count of licenses granted |
| `total-royalties-collected` | `uint` | Cumulative microSTX collected in royalties |

### Data Maps

| Map | Key | Description |
|---|---|---|
| `processes` | `process-id` | Core process record including ownership, lock state, versioning, and royalty settings |
| `process-versions` | `process-id` + `version` | Version history entries with content hashes and change summaries |
| `licenses` | `license-id` | License grants with type, expiry, and payment details |
| `licensee-process-license` | `licensee` + `process-id` | Fast lookup from licensee address to their license for a given process |
| `process-license-index` | `process-id` + `index` | Ordered index of license IDs per process |
| `process-operators` | `process-id` + `operator` | Per-process delegated operators |
| `audit-log` | `process-id` + `entry-index` | Immutable audit trail entries |
| `process-audit-count` | `process-id` | Entry counter per audit log |
| `global-operators` | `operator` | Contract-wide administrative operator whitelist |

---

## Contract Functions

### Vault Administration

#### `set-vault-active`

```clarity
(define-public (set-vault-active (active bool)))
```

Enables or disables the entire vault. When inactive, no new processes can be registered. Only the contract owner may call this function.

| Parameter | Type | Description |
|---|---|---|
| `active` | `bool` | `true` to enable the vault, `false` to disable it |

Returns: `(ok bool)`

---

#### `set-global-operator`

```clarity
(define-public (set-global-operator (operator principal) (authorized bool)))
```

Grants or revokes global operator status for a given address. Global operators can manage any process in the vault. Only the contract owner may call this function. The contract owner address cannot be assigned as a global operator.

| Parameter | Type | Description |
|---|---|---|
| `operator` | `principal` | Address to authorize or deauthorize |
| `authorized` | `bool` | `true` to grant access, `false` to revoke it |

Returns: `(ok bool)`

---

### Process Registration

#### `register-process`

```clarity
(define-public (register-process
  (title (string-ascii 120))
  (description-hash (buff 32))
  (content-hash (buff 32))
  (category uint)
  (confidentiality uint)
  (royalty-bps uint)
))
```

Registers a new process in the vault. The caller becomes both the owner and creator of the process. An initial version 1 entry is automatically created. A registration audit entry is recorded.

| Parameter | Type | Description |
|---|---|---|
| `title` | `string-ascii 120` | Human-readable process title (must be non-empty) |
| `description-hash` | `buff 32` | SHA-256 hash of the full process description document |
| `content-hash` | `buff 32` | SHA-256 hash of the process content at version 1 |
| `category` | `uint` | One of the five process category constants |
| `confidentiality` | `uint` | One of the four confidentiality level constants |
| `royalty-bps` | `uint` | Royalty rate in basis points (0–10000) |

Returns: `(ok uint)` — the assigned process ID

---

### Process Updates

#### `update-process-content`

```clarity
(define-public (update-process-content
  (process-id uint)
  (new-content-hash (buff 32))
  (change-summary (string-ascii 200))
  (new-description-hash (buff 32))
))
```

Creates a new version entry with an updated content hash and increments the version counter. Can be called by the process owner, an authorized operator, a global operator, or the contract owner. Hard-locked processes reject this call.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to update |
| `new-content-hash` | `buff 32` | SHA-256 hash of the updated content |
| `change-summary` | `string-ascii 200` | Human-readable summary of changes in this version |
| `new-description-hash` | `buff 32` | Updated SHA-256 hash of the description document |

Returns: `(ok uint)` — the new version number

---

#### `update-process-metadata`

```clarity
(define-public (update-process-metadata
  (process-id uint)
  (new-title (string-ascii 120))
  (new-category uint)
  (new-confidentiality uint)
))
```

Updates the title, category, and confidentiality classification of a process. Only the process owner can call this function. Hard-locked processes reject this call.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to update |
| `new-title` | `string-ascii 120` | Replacement title (must be non-empty) |
| `new-category` | `uint` | One of the five process category constants |
| `new-confidentiality` | `uint` | One of the four confidentiality level constants |

Returns: `(ok bool)`

---

#### `update-royalty`

```clarity
(define-public (update-royalty (process-id uint) (new-royalty-bps uint)))
```

Updates the royalty rate for a process. Only the process owner can call this function. Hard-locked processes reject this call.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to update |
| `new-royalty-bps` | `uint` | New royalty rate in basis points (0–10000) |

Returns: `(ok bool)`

---

### Locking

#### `soft-lock-process`

```clarity
(define-public (soft-lock-process (process-id uint)))
```

Applies a soft lock to a process. Soft-locked processes cannot be modified by operators or other authorized parties; only the owner retains modification rights. The lock can be removed with `unlock-process`. Only the process owner can call this function. Only processes in the `LOCK-NONE` state can be soft-locked.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to soft-lock |

Returns: `(ok bool)`

---

#### `hard-lock-process`

```clarity
(define-public (hard-lock-process (process-id uint)))
```

Applies a permanent hard lock to a process. After hard locking, no content updates, metadata changes, royalty adjustments, ownership transfers, or license grants are permitted. This action is irreversible. The process may have been in either `LOCK-NONE` or `LOCK-SOFT` state before hard locking.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to hard-lock |

Returns: `(ok bool)`

---

#### `unlock-process`

```clarity
(define-public (unlock-process (process-id uint)))
```

Removes a soft lock from a process, returning it to the `LOCK-NONE` state. Hard locks cannot be removed under any circumstances.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the soft-locked process to unlock |

Returns: `(ok bool)`

---

### Ownership Transfer

#### `transfer-ownership`

```clarity
(define-public (transfer-ownership (process-id uint) (new-owner principal)))
```

Transfers ownership of a process to a new principal. The original creator field is preserved. Only the current process owner can call this function. Hard-locked processes and transfers to the contract owner address are rejected.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to transfer |
| `new-owner` | `principal` | Address of the incoming owner |

Returns: `(ok bool)`

---

### Operator Management

#### `set-process-operator`

```clarity
(define-public (set-process-operator
  (process-id uint)
  (operator principal)
  (authorized bool)
))
```

Grants or revokes per-process operator status for a given address. Operators can update process content but cannot transfer ownership, apply locks, or grant licenses. Only the process owner can call this function.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process |
| `operator` | `principal` | Address to authorize or deauthorize |
| `authorized` | `bool` | `true` to grant operator status, `false` to revoke it |

Returns: `(ok bool)`

---

### License Management

#### `grant-license`

```clarity
(define-public (grant-license
  (process-id uint)
  (licensee principal)
  (license-type uint)
  (duration-blocks uint)
  (payment-amount uint)
))
```

Grants a license to a specific address. If a payment amount is provided, the corresponding STX is transferred from the licensee to the process owner at the time of grant. Each address may hold at most one active license per process. Only the process owner can call this function.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to license |
| `licensee` | `principal` | Address receiving the license |
| `license-type` | `uint` | One of the three license type constants |
| `duration-blocks` | `uint` | License duration in blocks; `u0` for a perpetual license |
| `payment-amount` | `uint` | Payment in microSTX; `u0` for a free grant |

Returns: `(ok uint)` — the assigned license ID

---

#### `revoke-license`

```clarity
(define-public (revoke-license (process-id uint) (licensee principal)))
```

Marks an existing license as revoked. Revoked licenses fail validity checks immediately. Only the process owner can call this function.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process |
| `licensee` | `principal` | Address whose license should be revoked |

Returns: `(ok bool)`

---

#### `pay-access-royalty`

```clarity
(define-public (pay-access-royalty (process-id uint) (duration-blocks uint)))
```

Self-service endpoint that allows any caller to acquire a Use license by paying the computed royalty. The royalty amount is derived from the process's basis points setting applied to a base of 1 STX (1,000,000 microSTX). The process must have a non-zero royalty rate. The caller must not already hold a license for the process.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to license |
| `duration-blocks` | `uint` | Desired license duration in blocks; `u0` for perpetual |

Returns: `(ok uint)` — the assigned license ID

---

### Deactivation and Reactivation

#### `deactivate-process`

```clarity
(define-public (deactivate-process (process-id uint)))
```

Marks a process as inactive, preventing self-service royalty payments and making non-public processes inaccessible through standard reads. Hard-locked processes cannot be deactivated. Only the process owner can call this function.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to deactivate |

Returns: `(ok bool)`

---

#### `reactivate-process`

```clarity
(define-public (reactivate-process (process-id uint)))
```

Restores an inactive process to active status. Only the process owner can call this function.

| Parameter | Type | Description |
|---|---|---|
| `process-id` | `uint` | ID of the process to reactivate |

Returns: `(ok bool)`

---

### Read-Only Functions

#### `get-process`

```clarity
(define-read-only (get-process (process-id uint)))
```

Returns the full process record without access control. Returns `none` if the process does not exist.

---

#### `get-process-secure`

```clarity
(define-read-only (get-process-secure (process-id uint)))
```

Returns the process record only if the caller is authorized to view it (owner, creator, operator, global operator, contract owner, valid licensee, or a public process). Returns `none` for unauthorized callers.

---

#### `get-process-version`

```clarity
(define-read-only (get-process-version (process-id uint) (version uint)))
```

Returns the version entry at the specified version number if the caller is authorized to view the process.

---

#### `get-current-version-content`

```clarity
(define-read-only (get-current-version-content (process-id uint)))
```

Returns the version entry for the current (latest) version of the process if the caller is authorized.

---

#### `get-license`

```clarity
(define-read-only (get-license (license-id uint)))
```

Returns the full license record for the given license ID.

---

#### `get-license-for-process`

```clarity
(define-read-only (get-license-for-process (process-id uint) (licensee principal)))
```

Returns the license lookup entry for a specific licensee and process combination.

---

#### `check-license-valid`

```clarity
(define-read-only (check-license-valid (license-id uint)))
```

Returns `true` if the license exists, is not revoked, and has not expired.

---

#### `check-access`

```clarity
(define-read-only (check-access (process-id uint) (addr principal)))
```

Returns `true` if the given address has any form of authorized access to the process, including ownership, operator status, global operator status, or a valid license.

---

#### `get-audit-entry`

```clarity
(define-read-only (get-audit-entry (process-id uint) (entry-index uint)))
```

Returns a single audit log entry by process ID and index.

---

#### `get-audit-count`

```clarity
(define-read-only (get-audit-count (process-id uint)))
```

Returns the total number of audit log entries for a process.

---

#### `get-process-operator-status`

```clarity
(define-read-only (get-process-operator-status (process-id uint) (operator principal)))
```

Returns the operator record for a given address and process, including authorization status and the block at which it was set.

---

#### `get-vault-stats`

```clarity
(define-read-only (get-vault-stats))
```

Returns a summary tuple with global vault metrics: total processes, total licenses issued, total royalties collected (microSTX), next process ID, next license ID, vault active flag, and current block height.

---

#### `get-process-license-at-index`

```clarity
(define-read-only (get-process-license-at-index (process-id uint) (index uint)))
```

Returns the license ID stored at a given index in the process's license index.

---

#### `is-hard-locked`

```clarity
(define-read-only (is-hard-locked (process-id uint)))
```

Returns `true` if the process is in the `LOCK-HARD` state.

---

#### `get-royalty-due`

```clarity
(define-read-only (get-royalty-due (process-id uint)))
```

Returns the computed royalty amount in microSTX for the given process based on its current basis points setting and the 1 STX base rate. Returns `none` if the process does not exist.

---

#### `get-contract-owner`

```clarity
(define-read-only (get-contract-owner))
```

Returns the principal of the contract owner.

---

#### `is-authorized-global-operator`

```clarity
(define-read-only (is-authorized-global-operator (operator principal)))
```

Returns `true` if the given principal holds active global operator status.

---

## Error Codes

| Constant | Code | Description |
|---|---|---|
| `ERR-NOT-OWNER` | `u100` | Caller is not the contract owner |
| `ERR-NOT-AUTHORIZED` | `u101` | Caller lacks permission for the requested operation |
| `ERR-PROCESS-NOT-FOUND` | `u102` | No process exists with the given ID |
| `ERR-PROCESS-EXISTS` | `u103` | Process already exists (reserved) |
| `ERR-PROCESS-LOCKED` | `u104` | Operation rejected due to active lock |
| `ERR-PROCESS-NOT-LOCKED` | `u105` | Operation requires a locked process |
| `ERR-INVALID-TITLE` | `u106` | Title is empty or otherwise invalid |
| `ERR-INVALID-HASH` | `u107` | Provided buffer is not exactly 32 bytes |
| `ERR-ACCESS-DENIED` | `u108` | Caller does not have view access |
| `ERR-INVALID-EXPIRY` | `u109` | Expiry block is invalid |
| `ERR-LICENSE-NOT-FOUND` | `u110` | No license exists with the given parameters |
| `ERR-LICENSE-EXPIRED` | `u111` | License has passed its expiry block |
| `ERR-ALREADY-GRANTED` | `u112` | Licensee already holds a license for this process |
| `ERR-INVALID-ROYALTY` | `u113` | Royalty basis points value exceeds 10000 |
| `ERR-INSUFFICIENT-PAYMENT` | `u114` | Payment amount does not meet the required royalty |
| `ERR-TRANSFER-FAILED` | `u115` | STX transfer could not be completed |
| `ERR-INVALID-VERSION` | `u116` | Specified version number is invalid |
| `ERR-MAX-VERSIONS` | `u117` | Process has reached the 50-version limit |
| `ERR-SELF-TRANSFER` | `u118` | Source and destination principal are identical |
| `ERR-ZERO-ADDRESS` | `u119` | Operation was attempted with a zero or null address |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.0 or later
- [Node.js](https://nodejs.org/) v18 or later (for the Clarinet JS SDK, optional)
- [Stacks CLI](https://docs.hiro.so/stacks-cli) (for mainnet or testnet deployment)

### Clone the Repository

```bash
git clone <repository-url>
cd process
```

### Install Clarinet

On macOS using Homebrew:

```bash
brew install clarinet
```

On Linux or Windows (via pre-built binary):

```bash
# Download the latest release from https://github.com/hirosystems/clarinet/releases
# and place the binary in your PATH
```

Verify installation:

```bash
clarinet --version
```

### Initialize the Project

If starting from the contract source only, initialize a Clarinet project and add the contract:

```bash
clarinet new process
cd process
```

Place `process.clar` in the `contracts/` directory, then register it in `Clarinet.toml`:

```toml
[contracts.process]
path = "contracts/process.clar"
clarity_version = 2
epoch = "2.5"
```

### Check Contract Syntax

```bash
clarinet check
```

---

## Testing

### Run the Test Console

```bash
clarinet console
```

Inside the REPL, register a process:

```clarity
(contract-call? .process register-process
  "Cold forging line v2"
  0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
  0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890
  u1
  u2
  u500
)
```

Read it back:

```clarity
(contract-call? .process get-process u1)
```

Check vault statistics:

```clarity
(contract-call? .process get-vault-stats)
```

### Run Automated Tests

If a test suite is present under `tests/`:

```bash
clarinet test
```

To run a specific test file:

```bash
clarinet test tests/process_test.ts
```

---

## Deployment

### Testnet Deployment

1. Generate or import a Stacks testnet wallet:

```bash
stacks-cli make-keychain -t
```

2. Fund the address from the [Stacks testnet faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).

3. Deploy using Clarinet:

```bash
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

Or deploy directly with the Stacks CLI:

```bash
stacks-cli deploy \
  --network testnet \
  --contract-name process \
  --contract-file contracts/process.clar \
  --fee 10000 \
  --nonce <your-nonce> \
  --private-key <your-private-key>
```

### Mainnet Deployment

1. Ensure your mainnet wallet holds sufficient STX for deployment fees.

2. Generate a mainnet deployment plan:

```bash
clarinet deployments generate --mainnet
```

3. Review the generated plan in `deployments/` and apply:

```bash
clarinet deployments apply --mainnet
```

4. Confirm deployment on the [Stacks Explorer](https://explorer.hiro.so/).

### Post-Deployment Verification

After deployment, confirm the contract owner is set correctly and the vault is active:

```bash
# Using the Stacks API
curl https://api.testnet.hiro.so/v2/contracts/call-read/<deployer-address>/process/get-contract-owner \
  -X POST \
  -H "Content-Type: application/json" \
  -d '{"sender": "<your-address>", "arguments": []}'
```

---

## Security Considerations

**Hard lock is irreversible.** Calling `hard-lock-process` permanently freezes a process record. There is no override, including by the contract owner. Verify all process data is correct before applying a hard lock.

**Content is stored off-chain.** The contract stores SHA-256 hashes, not raw content. The confidentiality guarantees depend on keeping the underlying documents secure in off-chain storage. Anyone with access to the original document can independently verify the hash.

**CONTRACT-OWNER is set at deploy time.** The `CONTRACT-OWNER` constant is bound to `tx-sender` at the moment the contract is deployed. There is no mechanism to transfer contract ownership after deployment. Use a dedicated deployment wallet that you control long-term.

**License uniqueness is enforced per process per address.** A given address can hold at most one license per process. Revoked licenses are not deleted; they remain in storage with `revoked: true`. A new license cannot be granted to the same address for the same process even after revocation.

**Royalty payments use STX transfers.** The `grant-license` and `pay-access-royalty` functions call `stx-transfer?` to move STX between parties. Ensure the licensee has sufficient STX balance before calling these functions, or the transaction will revert.

**Global operators have broad authority.** A global operator can manage any process in the vault, including updating content and granting licenses on behalf of any owner. Grant this role only to fully trusted addresses.

**Version limit.** Each process supports a maximum of 50 versions. Plan versioning strategy accordingly for long-lived processes.

---

## License

This contract is provided as reference implementation for on-chain intellectual property management. Review and audit the code before deploying to production. All contract logic is open for inspection on-chain after deployment.