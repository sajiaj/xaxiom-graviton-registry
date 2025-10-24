;; xaxiom-registry-framework
;; ========================================
;; SYSTEM RESPONSE CODES
;; ========================================
(define-constant ERR_ENTRY_ABSENT (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_INVALID_CODE (err u303))
(define-constant ERR_METRIC_BOUNDS (err u304))
(define-constant ERR_FORBIDDEN (err u305))
(define-constant ERR_SOURCE_INVALID (err u306))
(define-constant ERR_OPERATION_BLOCKED (err u307))
(define-constant ERR_PERMISSION_LACK (err u308))
(define-constant ERR_AUTH_FAILED (err u309))
(define-constant ERR_PRINCIPAL_CHECK (err u310))
(define-constant ERR_DUPLICATE_TRACK (err u311))
(define-constant ERR_NOT_MONITORED (err u312))

;; ========================================
;; AUTHORITY CONFIGURATION
;; ========================================
(define-constant PROTOCOL_AUTHORITY tx-sender)

;; ========================================
;; STATE VARIABLES
;; ========================================
(define-data-var archive-sequence uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

;; Core archive storage
(define-map graviton-registry
  { entry-code: uint }
  {
    entry-label: (string-ascii 64),
    custodian-address: principal,
    mass-metric-grams: uint,
    block-recorded: uint,
    source-zone: (string-ascii 32),
    tech-description: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Custodian tracking preferences
(define-map custodian-monitors
  { custodian-id: principal, entry-code: uint }
  {
    monitor-start-block: uint,
    monitor-update-block: uint
  }
)

;; Permission matrix
(define-map authorization-matrix
  { entry-code: uint, authorized-party: principal }
  {
    has-clearance: bool,
    cleared-by: principal,
    clearance-block: uint
  }
)

;; ========================================
;; VALIDATION HELPERS
;; ========================================

(define-private (entry-registered? (code uint))
  (is-some (map-get? graviton-registry { entry-code: code }))
)

(define-private (is-custodian? (code uint) (addr principal))
  (match (map-get? graviton-registry { entry-code: code })
    record (is-eq (get custodian-address record) addr)
    false
  )
)

(define-private (valid-address? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (has-clearance? (code uint) (addr principal))
  (match (map-get? authorization-matrix { entry-code: code, authorized-party: addr })
    auth-data (get has-clearance auth-data)
    false
  )
)

(define-private (is-monitored? (code uint) (addr principal))
  (is-some (map-get? custodian-monitors { custodian-id: addr, entry-code: code }))
)

(define-private (get-mass-value (code uint))
  (default-to u0 
    (get mass-metric-grams 
      (map-get? graviton-registry { entry-code: code })
    )
  )
)

;; ========================================
;; TAG VALIDATION LOGIC
;; ========================================

(define-private (validate-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-set (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-tag tags)) (len tags))
  )
)

;; ========================================
;; PUBLIC INTERFACE - REGISTRATION
;; ========================================

(define-public (register-new-entry (label (string-ascii 64)) (mass uint) (zone (string-ascii 32)) 
                                   (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-code (+ (var-get archive-sequence) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_CODE)
    (asserts! (< (len label) u65) ERR_INVALID_CODE)
    (asserts! (> mass u0) ERR_METRIC_BOUNDS)
    (asserts! (< mass u1000000000) ERR_METRIC_BOUNDS)
    (asserts! (> (len zone) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len zone) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len description) u0) ERR_INVALID_CODE)
    (asserts! (< (len description) u129) ERR_INVALID_CODE)
    (asserts! (validate-tag-set tags) ERR_INVALID_CODE)

    (map-insert graviton-registry
      { entry-code: new-code }
      {
        entry-label: label,
        custodian-address: tx-sender,
        mass-metric-grams: mass,
        block-recorded: block-height,
        source-zone: zone,
        tech-description: description,
        classification-tags: tags
      }
    )

    (map-insert authorization-matrix
      { entry-code: new-code, authorized-party: tx-sender }
      { 
        has-clearance: true,
        cleared-by: tx-sender,
        clearance-block: block-height
      }
    )

    (var-set archive-sequence new-code)
    (ok new-code)
  )
)

;; ========================================
;; MONITORING OPERATIONS
;; ========================================

(define-public (activate-monitoring (code uint))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (has-clearance? code tx-sender) ERR_PERMISSION_LACK)
    (asserts! (not (is-monitored? code tx-sender)) ERR_DUPLICATE_TRACK)

    (map-insert custodian-monitors
      { custodian-id: tx-sender, entry-code: code }
      {
        monitor-start-block: block-height,
        monitor-update-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (deactivate-monitoring (code uint))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-monitored? code tx-sender) ERR_NOT_MONITORED)

    (map-delete custodian-monitors { custodian-id: tx-sender, entry-code: code })
    (ok true)
  )
)

(define-read-only (check-monitoring-status (code uint))
  (ok (is-monitored? code tx-sender))
)

;; ========================================
;; AUTHORIZATION CONTROL
;; ========================================

(define-public (authorize-party (code uint) (party principal))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-custodian? code tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-eq party tx-sender)) ERR_AUTH_FAILED)

    (map-set authorization-matrix
      { entry-code: code, authorized-party: party }
      { 
        has-clearance: true,
        cleared-by: tx-sender,
        clearance-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-authorization (code uint) (party principal))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
      (auth-data (unwrap! (map-get? authorization-matrix { entry-code: code, authorized-party: party }) ERR_FORBIDDEN))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-custodian? code tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-eq party tx-sender)) ERR_AUTH_FAILED)

    (map-delete authorization-matrix { entry-code: code, authorized-party: party })

    (if (is-monitored? code party)
      (map-delete custodian-monitors { custodian-id: party, entry-code: code })
      true
    )
    (ok true)
  )
)

(define-read-only (check-authorization (code uint) (party principal))
  (ok (has-clearance? code party))
)

;; ========================================
;; ENTRY MODIFICATION
;; ========================================

(define-public (reassign-custodian (code uint) (new-custodian principal))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-custodian? code tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_AUTH_FAILED)
    (asserts! (valid-address? new-custodian) ERR_PRINCIPAL_CHECK)

    (map-set graviton-registry
      { entry-code: code }
      (merge record { custodian-address: new-custodian })
    )

    (map-set authorization-matrix
      { entry-code: code, authorized-party: new-custodian }
      {
        has-clearance: true,
        cleared-by: tx-sender,
        clearance-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (modify-entry-data (code uint) (new-label (string-ascii 64)) (new-mass uint) 
                                  (new-zone (string-ascii 32)) (new-description (string-ascii 128)) 
                                  (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-eq (get custodian-address record) tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len new-label) u0) ERR_INVALID_CODE)
    (asserts! (< (len new-label) u65) ERR_INVALID_CODE)
    (asserts! (> new-mass u0) ERR_METRIC_BOUNDS)
    (asserts! (< new-mass u1000000000) ERR_METRIC_BOUNDS)
    (asserts! (> (len new-zone) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len new-zone) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len new-description) u0) ERR_INVALID_CODE)
    (asserts! (< (len new-description) u129) ERR_INVALID_CODE)
    (asserts! (validate-tag-set new-tags) ERR_INVALID_CODE)

    (map-set graviton-registry
      { entry-code: code }
      (merge record { 
        entry-label: new-label, 
        mass-metric-grams: new-mass, 
        source-zone: new-zone, 
        tech-description: new-description, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (remove-entry (code uint))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-eq (get custodian-address record) tx-sender) ERR_FORBIDDEN)

    (map-delete graviton-registry { entry-code: code })
    (ok true)
  )
)

;; ========================================
;; ADVANCED SECURITY PROTOCOLS
;; ========================================

(define-public (perform-security-check (code uint) (verification-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
      (auth-data (unwrap! (map-get? authorization-matrix { entry-code: code, authorized-party: tx-sender }) ERR_PERMISSION_LACK))
      (computed-hash (+ code block-height (get mass-metric-grams record)))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (has-clearance? code tx-sender) ERR_PERMISSION_LACK)
    (asserts! (> (len operation-type) u0) ERR_INVALID_CODE)
    (asserts! (< (len operation-type) u33) ERR_INVALID_CODE)
    (asserts! (> verification-code u0) ERR_AUTH_FAILED)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_AUTH_FAILED)

    (map-set authorization-matrix
      { entry-code: code, authorized-party: tx-sender }
      (merge auth-data { clearance-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (log-interaction (code uint) (interaction-category (string-ascii 32)) (interaction-notes (string-ascii 96)))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (has-clearance? code tx-sender) ERR_PERMISSION_LACK)
    (asserts! (> (len interaction-category) u0) ERR_INVALID_CODE)
    (asserts! (< (len interaction-category) u33) ERR_INVALID_CODE)
    (asserts! (> (len interaction-notes) u0) ERR_INVALID_CODE)
    (asserts! (< (len interaction-notes) u97) ERR_INVALID_CODE)

    (map-set authorization-matrix
      { entry-code: code, authorized-party: tx-sender }
      { 
        has-clearance: true,
        cleared-by: tx-sender,
        clearance-block: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-entry-integrity (code uint))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
      (custodian-auth (map-get? authorization-matrix { entry-code: code, authorized-party: (get custodian-address record) }))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-custodian? code tx-sender) ERR_FORBIDDEN)

    (asserts! (is-some custodian-auth) ERR_PERMISSION_LACK)
    (asserts! (and (> (len (get entry-label record)) u0) (< (len (get entry-label record)) u65)) ERR_INVALID_CODE)
    (asserts! (and (> (get mass-metric-grams record) u0) (< (get mass-metric-grams record) u1000000000)) ERR_METRIC_BOUNDS)
    (asserts! (and (> (len (get source-zone record)) u0) (< (len (get source-zone record)) u33)) ERR_SOURCE_INVALID)
    (asserts! (and (> (len (get tech-description record)) u0) (< (len (get tech-description record)) u129)) ERR_INVALID_CODE)
    (asserts! (validate-tag-set (get classification-tags record)) ERR_INVALID_CODE)

    (ok true)
  )
)

(define-public (emergency-custodian-override (code uint) (override-custodian principal) (justification (string-ascii 64)))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (is-eq tx-sender PROTOCOL_AUTHORITY) ERR_FORBIDDEN)
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (valid-address? override-custodian) ERR_PRINCIPAL_CHECK)
    (asserts! (> (len justification) u0) ERR_INVALID_CODE)
    (asserts! (< (len justification) u65) ERR_INVALID_CODE)
    (asserts! (not (is-eq override-custodian (get custodian-address record))) ERR_AUTH_FAILED)

    (map-set graviton-registry
      { entry-code: code }
      (merge record { custodian-address: override-custodian })
    )

    (map-set authorization-matrix
      { entry-code: code, authorized-party: override-custodian }
      {
        has-clearance: true,
        cleared-by: PROTOCOL_AUTHORITY,
        clearance-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (purge-all-authorizations (code uint))
  (let
    (
      (record (unwrap! (map-get? graviton-registry { entry-code: code }) ERR_ENTRY_ABSENT))
    )
    (asserts! (entry-registered? code) ERR_ENTRY_ABSENT)
    (asserts! (is-custodian? code tx-sender) ERR_FORBIDDEN)

    (map-set authorization-matrix
      { entry-code: code, authorized-party: tx-sender }
      { 
        has-clearance: true,
        cleared-by: tx-sender,
        clearance-block: block-height
      }
    )
    (ok true)
  )
)

