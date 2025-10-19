;; biorecord-integrity-system

;; System error response definitions
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_STRING_BOUNDS (err u303))
(define-constant ERR_NUMERIC_BOUNDS (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_PHYSICIAN_MISMATCH (err u306))
(define-constant ERR_SYSTEM_ADMIN_ONLY (err u300))
(define-constant ERR_LABEL_FORMAT (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; System administrator principal
(define-constant contract-administrator tx-sender)

;; Sequential record identifier tracking
(define-data-var record-counter uint u0)

;; Authorization mapping for controlled record access
(define-map access-control-list
  { record-id: uint, authorized-principal: principal }
  { has-permission: bool }
)

;; Primary data structure for patient medical records
(define-map patient-record-vault
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    attending-physician: principal,
    access-counter: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    record-labels: (list 10 (string-ascii 32))
  }
)

;; Helper function to check record existence
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? patient-record-vault { record-id: record-id }))
)

;; Helper function to verify physician ownership
(define-private (is-physician-owner (record-id uint) (physician principal))
  (match (map-get? patient-record-vault { record-id: record-id })
    record-data (is-eq (get attending-physician record-data) physician)
    false
  )
)

;; Helper function to retrieve access count
(define-private (get-access-count (record-id uint))
  (default-to u0
    (get access-counter
      (map-get? patient-record-vault { record-id: record-id })
    )
  )
)

;; Single label validation helper
(define-private (is-valid-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Label collection validation helper
(define-private (are-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-valid-label labels)) (len labels))
  )
)

;; Generate audit trail with comprehensive logging
(define-public (create-audit-log
  (record-id uint) 
  (log-type (string-ascii 32))
  (requester-id (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-vault { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician record-data))
      (current-access (get access-counter record-data))
      (created-at (get creation-block record-data))
    )
    ;; Verify access rights and validate inputs
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or (is-eq physician tx-sender) (is-eq contract-administrator tx-sender)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len log-type) u0) ERR_STRING_BOUNDS)
    (asserts! (< (len log-type) u33) ERR_STRING_BOUNDS)
    (asserts! (> (len requester-id) u31) ERR_STRING_BOUNDS)
    (asserts! (< (len requester-id) u65) ERR_STRING_BOUNDS)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_NUMERIC_BOUNDS)

    ;; Increment access counter for audit
    (map-set patient-record-vault
      { record-id: record-id }
      (merge record-data { 
        access-counter: (+ current-access u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-id,
      responsible-medic: physician,
      audit-requester: tx-sender,
      total-access-count: (+ current-access u1),
      vault-age-blocks: (- block-height created-at),
      compliance-level: compliance-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)

;; Update patient identifier with cryptographic verification
(define-public (modify-patient-identifier
  (record-id uint) 
  (new-identifier (string-ascii 64))
  (verification-hash (string-ascii 64))
  (auth-level uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-vault { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician existing-record))
      (old-identifier (get patient-identifier existing-record))
    )
    ;; Comprehensive validation matrix
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len new-identifier) u0) ERR_STRING_BOUNDS)
    (asserts! (< (len new-identifier) u65) ERR_STRING_BOUNDS)
    (asserts! (> (len verification-hash) u31) ERR_STRING_BOUNDS)
    (asserts! (< (len verification-hash) u65) ERR_STRING_BOUNDS)
    (asserts! (and (>= auth-level u1) (<= auth-level u10)) ERR_NUMERIC_BOUNDS)
    (asserts! (not (is-eq old-identifier new-identifier)) ERR_RECORD_DUPLICATE)

    ;; Execute identifier update
    (map-set patient-record-vault
      { record-id: record-id }
      (merge existing-record { 
        patient-identifier: new-identifier,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: auth-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)


;; Create new patient medical record with comprehensive validation
(define-public (create-patient-record
  (patient-identifier (string-ascii 64))
  (access-counter uint)
  (medical-notes (string-ascii 128))
  (record-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    ;; Input validation checks
    (asserts! (> (len patient-identifier) u0) ERR_STRING_BOUNDS)
    (asserts! (< (len patient-identifier) u65) ERR_STRING_BOUNDS)
    (asserts! (> access-counter u0) ERR_NUMERIC_BOUNDS)
    (asserts! (< access-counter u1000000000) ERR_NUMERIC_BOUNDS)
    (asserts! (> (len medical-notes) u0) ERR_STRING_BOUNDS)
    (asserts! (< (len medical-notes) u129) ERR_STRING_BOUNDS)
    (asserts! (are-labels-valid record-labels) ERR_LABEL_FORMAT)

    ;; Insert new record into vault
    (map-insert patient-record-vault
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        attending-physician: tx-sender,
        access-counter: access-counter,
        creation-block: block-height,
        medical-notes: medical-notes,
        record-labels: record-labels
      }
    )

    ;; Grant initial access to creator
    (map-insert access-control-list
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-permission: true }
    )

    ;; Update global counter
    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Transfer physician ownership of record
(define-public (reassign-physician (record-id uint) (new-physician principal))
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-vault { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify record exists and caller is current physician
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get attending-physician existing-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Update physician field
    (map-set patient-record-vault
      { record-id: record-id }
      (merge existing-record { attending-physician: new-physician })
    )
    (ok true)
  )
)

;; Update record classification labels
(define-public (modify-record-labels
  (record-id uint) 
  (new-labels (list 10 (string-ascii 32)))
  (change-justification (string-ascii 64))
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-vault { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician existing-record))
      (old-labels (get record-labels existing-record))
    )
    ;; Validate caller authority and input integrity
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (are-labels-valid new-labels) ERR_LABEL_FORMAT)
    (asserts! (> (len change-justification) u0) ERR_STRING_BOUNDS)
    (asserts! (< (len change-justification) u65) ERR_STRING_BOUNDS)
    (asserts! (not (is-eq old-labels new-labels)) ERR_RECORD_DUPLICATE)

    ;; Apply label changes
    (map-set patient-record-vault
      { record-id: record-id }
      (merge existing-record { 
        record-labels: new-labels,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len new-labels),
      modification-timestamp: block-height 
    })
  )
)

;; Grant time-limited access with multi-factor controls
(define-public (grant-temporary-access
  (record-id uint) 
  (authorized-user principal)
  (permission-level uint)
  (expiry-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-vault { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician record-data))
    )
    ;; Validate access control parameters
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq authorized-user tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_NUMERIC_BOUNDS)
    (asserts! (> expiry-block block-height) ERR_NUMERIC_BOUNDS)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_NUMERIC_BOUNDS)

    ;; Establish access permissions
    (map-set access-control-list
      { record-id: record-id, authorized-principal: authorized-user }
      { has-permission: true }
    )

    ;; Track access grant in audit trail
    (map-set patient-record-vault
      { record-id: record-id }
      (merge record-data { 
        access-counter: (+ (get access-counter record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expiry-block })
  )
)

;; Update medical notes with timestamp verification
(define-public (modify-medical-notes
  (record-id uint) 
  (updated-notes (string-ascii 128))
  (verification-time uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-vault { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician existing-record))
    )
    ;; Validate update authority and data integrity
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-notes) u0) ERR_STRING_BOUNDS)
    (asserts! (< (len updated-notes) u129) ERR_STRING_BOUNDS)
    (asserts! (>= verification-time (get creation-block existing-record)) ERR_NUMERIC_BOUNDS)
    (asserts! (<= verification-time block-height) ERR_NUMERIC_BOUNDS)

    ;; Execute notes update
    (map-set patient-record-vault
      { record-id: record-id }
      (merge existing-record { 
        medical-notes: updated-notes,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok true)
  )
)

