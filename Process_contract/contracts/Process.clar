;; Process - Industrial Manufacturing IP Vault
;; Proprietary production techniques, tooling configurations,
;; and process optimizations under lock.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-OWNER (err u100))
(define-constant ERR-NOT-AUTHORIZED (err u101))
(define-constant ERR-PROCESS-NOT-FOUND (err u102))
(define-constant ERR-PROCESS-EXISTS (err u103))
(define-constant ERR-PROCESS-LOCKED (err u104))
(define-constant ERR-PROCESS-NOT-LOCKED (err u105))
(define-constant ERR-INVALID-TITLE (err u106))
(define-constant ERR-INVALID-HASH (err u107))
(define-constant ERR-ACCESS-DENIED (err u108))
(define-constant ERR-INVALID-EXPIRY (err u109))
(define-constant ERR-LICENSE-NOT-FOUND (err u110))
(define-constant ERR-LICENSE-EXPIRED (err u111))
(define-constant ERR-ALREADY-GRANTED (err u112))
(define-constant ERR-INVALID-ROYALTY (err u113))
(define-constant ERR-INSUFFICIENT-PAYMENT (err u114))
(define-constant ERR-TRANSFER-FAILED (err u115))
(define-constant ERR-INVALID-VERSION (err u116))
(define-constant ERR-MAX-VERSIONS (err u117))
(define-constant ERR-SELF-TRANSFER (err u118))
(define-constant ERR-ZERO-ADDRESS (err u119))

;; Process categories
(define-constant CATEGORY-PRODUCTION u1)
(define-constant CATEGORY-TOOLING u2)
(define-constant CATEGORY-OPTIMIZATION u3)
(define-constant CATEGORY-QUALITY u4)
(define-constant CATEGORY-SAFETY u5)

;; Confidentiality levels
(define-constant LEVEL-PUBLIC u1)
(define-constant LEVEL-INTERNAL u2)
(define-constant LEVEL-CONFIDENTIAL u3)
(define-constant LEVEL-SECRET u4)

;; Lock states
(define-constant LOCK-NONE u0)
(define-constant LOCK-SOFT u1)   ;; owner can still modify
(define-constant LOCK-HARD u2)   ;; immutable, no modifications allowed

;; License types
(define-constant LICENSE-VIEW u1)
(define-constant LICENSE-USE u2)
(define-constant LICENSE-SUBLICENSE u3)

(define-constant MAX-VERSIONS u50)
(define-constant MAX-ROYALTY-BPS u10000) ;; 100% in basis points
(define-constant BLOCKS-PER-DAY u144)

;; ============================================================
;; DATA VARS
;; ============================================================

(define-data-var next-process-id uint u1)
(define-data-var next-license-id uint u1)
(define-data-var vault-active bool true)
(define-data-var total-processes uint u0)
(define-data-var total-licenses-issued uint u0)
(define-data-var total-royalties-collected uint u0)

;; ============================================================
;; DATA MAPS
;; ============================================================

;; Core process record
(define-map processes
  { process-id: uint }
  {
    title: (string-ascii 120),
    description-hash: (buff 32),   ;; SHA-256 of full description
    category: uint,
    confidentiality: uint,
    owner: principal,
    creator: principal,
    lock-state: uint,
    locked-at-block: uint,
    registered-at-block: uint,
    last-updated-block: uint,
    current-version: uint,
    royalty-bps: uint,             ;; royalty in basis points
    license-count: uint,
    active: bool
  }
)

;; Process version history
(define-map process-versions
  { process-id: uint, version: uint }
  {
    content-hash: (buff 32),       ;; hash of version content
    change-summary: (string-ascii 200),
    updated-by: principal,
    block-height: uint,
    parent-version: uint
  }
)

;; License grants for process access
(define-map licenses
  { license-id: uint }
  {
    process-id: uint,
    licensee: principal,
    license-type: uint,
    granted-by: principal,
    granted-at-block: uint,
    expires-at-block: uint,        ;; 0 = perpetual
    payment-amount: uint,
    revoked: bool
  }
)

;; Quick lookup: licensee -> license for a process
(define-map licensee-process-license
  { licensee: principal, process-id: uint }
  { license-id: uint }
)

;; All licenses for a process
(define-map process-license-index
  { process-id: uint, index: uint }
  { license-id: uint }
)

;; Authorized operators per process (can update, not transfer/lock)
(define-map process-operators
  { process-id: uint, operator: principal }
  { authorized: bool, added-at-block: uint }
)

;; Audit log for sensitive operations
(define-map audit-log
  { process-id: uint, entry-index: uint }
  {
    action: (string-ascii 40),
    actor: principal,
    block-height: uint,
    detail-hash: (buff 32)
  }
)

(define-map process-audit-count
  { process-id: uint }
  { count: uint }
)

;; Global operator whitelist (contract-level admins)
(define-map global-operators
  { operator: principal }
  { authorized: bool }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-global-operator (addr principal))
  (default-to false (get authorized (map-get? global-operators { operator: addr })))
)

(define-private (is-process-owner (process-id uint))
  (match (map-get? processes { process-id: process-id })
    process (is-eq tx-sender (get owner process))
    false
  )
)

(define-private (is-process-operator (process-id uint) (addr principal))
  (default-to false
    (get authorized
      (map-get? process-operators { process-id: process-id, operator: addr })
    )
  )
)

(define-private (process-exists (process-id uint))
  (is-some (map-get? processes { process-id: process-id }))
)

(define-private (can-manage-process (process-id uint))
  (or
    (is-process-owner process-id)
    (is-process-operator process-id tx-sender)
    (is-global-operator tx-sender)
    (is-contract-owner)
  )
)

(define-private (get-process-lock-state (process-id uint))
  (default-to LOCK-NONE
    (get lock-state (map-get? processes { process-id: process-id }))
  )
)

(define-private (validate-category (category uint))
  (or
    (is-eq category CATEGORY-PRODUCTION)
    (is-eq category CATEGORY-TOOLING)
    (is-eq category CATEGORY-OPTIMIZATION)
    (is-eq category CATEGORY-QUALITY)
    (is-eq category CATEGORY-SAFETY)
  )
)

(define-private (validate-confidentiality (level uint))
  (or
    (is-eq level LEVEL-PUBLIC)
    (is-eq level LEVEL-INTERNAL)
    (is-eq level LEVEL-CONFIDENTIAL)
    (is-eq level LEVEL-SECRET)
  )
)

(define-private (validate-license-type (ltype uint))
  (or
    (is-eq ltype LICENSE-VIEW)
    (is-eq ltype LICENSE-USE)
    (is-eq ltype LICENSE-SUBLICENSE)
  )
)

(define-private (is-license-valid (license-id uint))
  (match (map-get? licenses { license-id: license-id })
    lic
      (and
        (not (get revoked lic))
        (or
          (is-eq (get expires-at-block lic) u0)
          (>= (get expires-at-block lic) stacks-block-height)
        )
      )
    false
  )
)

(define-private (has-valid-license (process-id uint) (addr principal))
  (match (map-get? licensee-process-license { licensee: addr, process-id: process-id })
    entry (is-license-valid (get license-id entry))
    false
  )
)

(define-private (can-view-process (process-id uint))
  (match (map-get? processes { process-id: process-id })
    process
      (or
        (is-eq tx-sender (get owner process))
        (is-eq tx-sender (get creator process))
        (is-process-operator process-id tx-sender)
        (is-global-operator tx-sender)
        (is-contract-owner)
        (and
          (is-eq (get confidentiality process) LEVEL-PUBLIC)
          (get active process)
        )
        (has-valid-license process-id tx-sender)
      )
    false
  )
)

(define-private (mint-process-id)
  (let ((current (var-get next-process-id)))
    (var-set next-process-id (+ current u1))
    current
  )
)

(define-private (mint-license-id)
  (let ((current (var-get next-license-id)))
    (var-set next-license-id (+ current u1))
    current
  )
)

(define-private (record-audit
  (process-id uint)
  (action (string-ascii 40))
  (detail-hash (buff 32))
)
  (let (
    (current-count
      (default-to u0
        (get count (map-get? process-audit-count { process-id: process-id }))
      )
    )
  )
    (map-set audit-log
      { process-id: process-id, entry-index: current-count }
      {
        action: action,
        actor: tx-sender,
        block-height: stacks-block-height,
        detail-hash: detail-hash
      }
    )
    (map-set process-audit-count
      { process-id: process-id }
      { count: (+ current-count u1) }
    )
    true
  )
)

;; ============================================================
;; PUBLIC FUNCTIONS
;; ============================================================

;; --- Vault Administration ---

(define-public (set-vault-active (active bool))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (ok (var-set vault-active active))
  )
)

(define-public (set-global-operator (operator principal) (authorized bool))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (asserts! (not (is-eq operator CONTRACT-OWNER)) ERR-SELF-TRANSFER)
    (ok (map-set global-operators { operator: operator } { authorized: authorized }))
  )
)

;; --- Process Registration ---

(define-public (register-process
  (title (string-ascii 120))
  (description-hash (buff 32))
  (content-hash (buff 32))
  (category uint)
  (confidentiality uint)
  (royalty-bps uint)
)
  (let ((process-id (mint-process-id)))
    (asserts! (var-get vault-active) ERR-NOT-AUTHORIZED)
    (asserts! (> (len title) u0) ERR-INVALID-TITLE)
    (asserts! (validate-category category) ERR-NOT-AUTHORIZED)
    (asserts! (validate-confidentiality confidentiality) ERR-NOT-AUTHORIZED)
    (asserts! (<= royalty-bps MAX-ROYALTY-BPS) ERR-INVALID-ROYALTY)
    (asserts! (is-eq (len description-hash) u32) ERR-INVALID-HASH)
    (asserts! (is-eq (len content-hash) u32) ERR-INVALID-HASH)

    (map-set processes
      { process-id: process-id }
      {
        title: title,
        description-hash: description-hash,
        category: category,
        confidentiality: confidentiality,
        owner: tx-sender,
        creator: tx-sender,
        lock-state: LOCK-NONE,
        locked-at-block: u0,
        registered-at-block: stacks-block-height,
        last-updated-block: stacks-block-height,
        current-version: u1,
        royalty-bps: royalty-bps,
        license-count: u0,
        active: true
      }
    )

    ;; Store version 1
    (map-set process-versions
      { process-id: process-id, version: u1 }
      {
        content-hash: content-hash,
        change-summary: "Initial registration",
        updated-by: tx-sender,
        block-height: stacks-block-height,
        parent-version: u0
      }
    )

    (var-set total-processes (+ (var-get total-processes) u1))
    (record-audit process-id "register" description-hash)

    (ok process-id)
  )
)

;; --- Process Updates ---

(define-public (update-process-content
  (process-id uint)
  (new-content-hash (buff 32))
  (change-summary (string-ascii 200))
  (new-description-hash (buff 32))
)
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
    (current-version (get current-version process))
    (next-version (+ current-version u1))
  )
    (asserts! (process-exists process-id) ERR-PROCESS-NOT-FOUND)
    (asserts! (can-manage-process process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get lock-state process) LOCK-HARD)) ERR-PROCESS-LOCKED)
    (asserts! (is-eq (len new-content-hash) u32) ERR-INVALID-HASH)
    (asserts! (< current-version MAX-VERSIONS) ERR-MAX-VERSIONS)

    (map-set process-versions
      { process-id: process-id, version: next-version }
      {
        content-hash: new-content-hash,
        change-summary: change-summary,
        updated-by: tx-sender,
        block-height: stacks-block-height,
        parent-version: current-version
      }
    )

    (map-set processes
      { process-id: process-id }
      (merge process {
        description-hash: new-description-hash,
        current-version: next-version,
        last-updated-block: stacks-block-height
      })
    )

    (record-audit process-id "update-content" new-content-hash)
    (ok next-version)
  )
)

(define-public (update-process-metadata
  (process-id uint)
  (new-title (string-ascii 120))
  (new-category uint)
  (new-confidentiality uint)
)
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get lock-state process) LOCK-HARD)) ERR-PROCESS-LOCKED)
    (asserts! (> (len new-title) u0) ERR-INVALID-TITLE)
    (asserts! (validate-category new-category) ERR-NOT-AUTHORIZED)
    (asserts! (validate-confidentiality new-confidentiality) ERR-NOT-AUTHORIZED)

    (map-set processes
      { process-id: process-id }
      (merge process {
        title: new-title,
        category: new-category,
        confidentiality: new-confidentiality,
        last-updated-block: stacks-block-height
      })
    )

    (record-audit process-id "update-metadata" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok true)
  )
)

(define-public (update-royalty
  (process-id uint)
  (new-royalty-bps uint)
)
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get lock-state process) LOCK-HARD)) ERR-PROCESS-LOCKED)
    (asserts! (<= new-royalty-bps MAX-ROYALTY-BPS) ERR-INVALID-ROYALTY)

    (map-set processes
      { process-id: process-id }
      (merge process { royalty-bps: new-royalty-bps })
    )
    (ok true)
  )
)

;; --- Locking ---

(define-public (soft-lock-process (process-id uint))
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get lock-state process) LOCK-NONE) ERR-PROCESS-LOCKED)

    (map-set processes
      { process-id: process-id }
      (merge process {
        lock-state: LOCK-SOFT,
        locked-at-block: stacks-block-height
      })
    )

    (record-audit process-id "soft-lock" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok true)
  )
)

(define-public (hard-lock-process (process-id uint))
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get lock-state process) LOCK-HARD)) ERR-PROCESS-LOCKED)

    (map-set processes
      { process-id: process-id }
      (merge process {
        lock-state: LOCK-HARD,
        locked-at-block: stacks-block-height
      })
    )

    (record-audit process-id "hard-lock" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok true)
  )
)

(define-public (unlock-process (process-id uint))
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    ;; Only soft locks can be removed; hard locks are permanent
    (asserts! (is-eq (get lock-state process) LOCK-SOFT) ERR-PROCESS-LOCKED)

    (map-set processes
      { process-id: process-id }
      (merge process {
        lock-state: LOCK-NONE,
        locked-at-block: u0
      })
    )

    (record-audit process-id "unlock" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok true)
  )
)

;; --- Ownership Transfer ---

(define-public (transfer-ownership
  (process-id uint)
  (new-owner principal)
)
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get lock-state process) LOCK-HARD)) ERR-PROCESS-LOCKED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR-SELF-TRANSFER)
    (asserts! (not (is-eq new-owner CONTRACT-OWNER)) ERR-NOT-AUTHORIZED)

    (map-set processes
      { process-id: process-id }
      (merge process { owner: new-owner })
    )

    (record-audit process-id "transfer-ownership" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok true)
  )
)

;; --- Operator Management ---

(define-public (set-process-operator
  (process-id uint)
  (operator principal)
  (authorized bool)
)
  (begin
    (asserts! (process-exists process-id) ERR-PROCESS-NOT-FOUND)
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq operator tx-sender)) ERR-SELF-TRANSFER)

    (map-set process-operators
      { process-id: process-id, operator: operator }
      { authorized: authorized, added-at-block: stacks-block-height }
    )
    (ok true)
  )
)

;; --- License Management ---

(define-public (grant-license
  (process-id uint)
  (licensee principal)
  (license-type uint)
  (duration-blocks uint)   ;; 0 = perpetual
  (payment-amount uint)
)
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
    (license-id (mint-license-id))
    (expires-at (if (is-eq duration-blocks u0) u0 (+ stacks-block-height duration-blocks)))
    (license-count (get license-count process))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (validate-license-type license-type) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq licensee tx-sender)) ERR-SELF-TRANSFER)
    (asserts!
      (is-none (map-get? licensee-process-license { licensee: licensee, process-id: process-id }))
      ERR-ALREADY-GRANTED
    )

    ;; Collect payment if required
    (if (> payment-amount u0)
      (begin
        (try! (stx-transfer? payment-amount licensee tx-sender))
        (var-set total-royalties-collected (+ (var-get total-royalties-collected) payment-amount))
      )
      true
    )

    (map-set licenses
      { license-id: license-id }
      {
        process-id: process-id,
        licensee: licensee,
        license-type: license-type,
        granted-by: tx-sender,
        granted-at-block: stacks-block-height,
        expires-at-block: expires-at,
        payment-amount: payment-amount,
        revoked: false
      }
    )

    (map-set licensee-process-license
      { licensee: licensee, process-id: process-id }
      { license-id: license-id }
    )

    (map-set process-license-index
      { process-id: process-id, index: license-count }
      { license-id: license-id }
    )

    (map-set processes
      { process-id: process-id }
      (merge process { license-count: (+ license-count u1) })
    )

    (var-set total-licenses-issued (+ (var-get total-licenses-issued) u1))
    (record-audit process-id "grant-license" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok license-id)
  )
)

(define-public (revoke-license
  (process-id uint)
  (licensee principal)
)
  (let (
    (entry (unwrap!
      (map-get? licensee-process-license { licensee: licensee, process-id: process-id })
      ERR-LICENSE-NOT-FOUND
    ))
    (license-id (get license-id entry))
    (lic (unwrap! (map-get? licenses { license-id: license-id }) ERR-LICENSE-NOT-FOUND))
  )
    (asserts! (process-exists process-id) ERR-PROCESS-NOT-FOUND)
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (not (get revoked lic)) ERR-LICENSE-NOT-FOUND)

    (map-set licenses
      { license-id: license-id }
      (merge lic { revoked: true })
    )

    (record-audit process-id "revoke-license" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok true)
  )
)

;; Pay royalty to access a public process (self-service)
(define-public (pay-access-royalty
  (process-id uint)
  (duration-blocks uint)
)
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
    (royalty-bps (get royalty-bps process))
    (base-payment u1000000)   ;; 1 STX base in microSTX
    (royalty-due (/ (* base-payment royalty-bps) u10000))
    (owner (get owner process))
    (license-id (mint-license-id))
    (expires-at (if (is-eq duration-blocks u0) u0 (+ stacks-block-height duration-blocks)))
    (license-count (get license-count process))
  )
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq tx-sender owner)) ERR-SELF-TRANSFER)
    (asserts! (> royalty-bps u0) ERR-NOT-AUTHORIZED)
    (asserts!
      (is-none (map-get? licensee-process-license { licensee: tx-sender, process-id: process-id }))
      ERR-ALREADY-GRANTED
    )

    ;; Transfer royalty payment to process owner
    (try! (stx-transfer? royalty-due tx-sender owner))
    (var-set total-royalties-collected (+ (var-get total-royalties-collected) royalty-due))

    (map-set licenses
      { license-id: license-id }
      {
        process-id: process-id,
        licensee: tx-sender,
        license-type: LICENSE-USE,
        granted-by: owner,
        granted-at-block: stacks-block-height,
        expires-at-block: expires-at,
        payment-amount: royalty-due,
        revoked: false
      }
    )

    (map-set licensee-process-license
      { licensee: tx-sender, process-id: process-id }
      { license-id: license-id }
    )

    (map-set process-license-index
      { process-id: process-id, index: license-count }
      { license-id: license-id }
    )

    (map-set processes
      { process-id: process-id }
      (merge process { license-count: (+ license-count u1) })
    )

    (var-set total-licenses-issued (+ (var-get total-licenses-issued) u1))
    (ok license-id)
  )
)

;; --- Deactivation ---

(define-public (deactivate-process (process-id uint))
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (get active process) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get lock-state process) LOCK-HARD)) ERR-PROCESS-LOCKED)

    (map-set processes
      { process-id: process-id }
      (merge process { active: false })
    )

    (record-audit process-id "deactivate" 0x0000000000000000000000000000000000000000000000000000000000000000)
    (ok true)
  )
)

(define-public (reactivate-process (process-id uint))
  (let (
    (process (unwrap! (map-get? processes { process-id: process-id }) ERR-PROCESS-NOT-FOUND))
  )
    (asserts! (is-process-owner process-id) ERR-NOT-AUTHORIZED)
    (asserts! (not (get active process)) ERR-NOT-AUTHORIZED)

    (map-set processes
      { process-id: process-id }
      (merge process { active: true })
    )
    (ok true)
  )
)

;; ============================================================
;; READ-ONLY FUNCTIONS
;; ============================================================

(define-read-only (get-process (process-id uint))
  (map-get? processes { process-id: process-id })
)

;; Returns process metadata only if caller is authorized to view it
(define-read-only (get-process-secure (process-id uint))
  (if (can-view-process process-id)
    (map-get? processes { process-id: process-id })
    none
  )
)

(define-read-only (get-process-version
  (process-id uint)
  (version uint)
)
  (if (can-view-process process-id)
    (map-get? process-versions { process-id: process-id, version: version })
    none
  )
)

(define-read-only (get-current-version-content (process-id uint))
  (match (map-get? processes { process-id: process-id })
    process
      (if (can-view-process process-id)
        (map-get? process-versions
          { process-id: process-id, version: (get current-version process) }
        )
        none
      )
    none
  )
)

(define-read-only (get-license (license-id uint))
  (map-get? licenses { license-id: license-id })
)

(define-read-only (get-license-for-process (process-id uint) (licensee principal))
  (map-get? licensee-process-license { licensee: licensee, process-id: process-id })
)

(define-read-only (check-license-valid (license-id uint))
  (is-license-valid license-id)
)

(define-read-only (check-access (process-id uint) (addr principal))
  (or
    (match (map-get? processes { process-id: process-id })
      process
        (or
          (is-eq addr (get owner process))
          (is-eq addr (get creator process))
          (is-eq addr CONTRACT-OWNER)
        )
      false
    )
    (is-process-operator process-id addr)
    (is-global-operator addr)
    (has-valid-license process-id addr)
  )
)

(define-read-only (get-audit-entry (process-id uint) (entry-index uint))
  (map-get? audit-log { process-id: process-id, entry-index: entry-index })
)

(define-read-only (get-audit-count (process-id uint))
  (default-to u0 (get count (map-get? process-audit-count { process-id: process-id })))
)

(define-read-only (get-process-operator-status (process-id uint) (operator principal))
  (map-get? process-operators { process-id: process-id, operator: operator })
)

(define-read-only (get-vault-stats)
  {
    total-processes: (var-get total-processes),
    total-licenses-issued: (var-get total-licenses-issued),
    total-royalties-collected: (var-get total-royalties-collected),
    next-process-id: (var-get next-process-id),
    next-license-id: (var-get next-license-id),
    vault-active: (var-get vault-active),
    current-block: stacks-block-height
  }
)

(define-read-only (get-process-license-at-index (process-id uint) (index uint))
  (map-get? process-license-index { process-id: process-id, index: index })
)

(define-read-only (is-hard-locked (process-id uint))
  (is-eq (get-process-lock-state process-id) LOCK-HARD)
)

(define-read-only (get-royalty-due (process-id uint))
  (match (map-get? processes { process-id: process-id })
    process
      (let (
        (royalty-bps (get royalty-bps process))
        (base-payment u1000000)
      )
        (some (/ (* base-payment royalty-bps) u10000))
      )
    none
  )
)

(define-read-only (get-contract-owner)
  CONTRACT-OWNER
)

(define-read-only (is-authorized-global-operator (operator principal))
  (is-global-operator operator)
)
