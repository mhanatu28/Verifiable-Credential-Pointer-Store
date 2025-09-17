(define-constant ERR_NOT_AUTHORIZED (err u100))
(define-constant ERR_ALREADY_EXISTS (err u101))
(define-constant ERR_NOT_FOUND (err u102))
(define-constant ERR_INVALID_DID (err u103))
(define-constant ERR_INVALID_CREDENTIAL (err u104))
(define-constant ERR_EXPIRED (err u105))

(define-data-var contract-owner principal tx-sender)

(define-map dids
  principal
  {
    did-document: (string-ascii 256),
    created-at: uint,
    updated-at: uint,
    status: (string-ascii 20)
  }
)

(define-map credential-pointers
  { holder: principal, credential-id: (string-ascii 64) }
  {
    issuer: principal,
    schema-hash: (string-ascii 64),
    issuance-date: uint,
    expiry-date: (optional uint),
    revoked: bool,
    verification-method: (string-ascii 128),
    metadata: (string-ascii 256)
  }
)

(define-map verifier-permissions
  principal
  {
    authorized: bool,
    permissions: (list 10 (string-ascii 32)),
    granted-by: principal,
    granted-at: uint
  }
)

(define-map verification-logs
  { verifier: principal, holder: principal, credential-id: (string-ascii 64), timestamp: uint }
  {
    result: bool,
    reason: (string-ascii 128)
  }
)

(define-read-only (get-contract-owner)
  (var-get contract-owner)
)

(define-public (set-contract-owner (new-owner principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR_NOT_AUTHORIZED)
    (ok (var-set contract-owner new-owner))
  )
)

(define-public (register-did (did-document (string-ascii 256)))
  (let ((current-block stacks-block-height))
    (match (map-get? dids tx-sender)
      existing-did ERR_ALREADY_EXISTS
      (ok (map-set dids tx-sender {
        did-document: did-document,
        created-at: current-block,
        updated-at: current-block,
        status: "active"
      }))
    )
  )
)

(define-public (update-did (did-document (string-ascii 256)))
  (let ((current-block stacks-block-height))
    (match (map-get? dids tx-sender)
      existing-did
      (ok (map-set dids tx-sender {
        did-document: did-document,
        created-at: (get created-at existing-did),
        updated-at: current-block,
        status: "active"
      }))
      ERR_NOT_FOUND
    )
  )
)

(define-public (deactivate-did)
  (let ((current-block stacks-block-height))
    (match (map-get? dids tx-sender)
      existing-did
      (ok (map-set dids tx-sender {
        did-document: (get did-document existing-did),
        created-at: (get created-at existing-did),
        updated-at: current-block,
        status: "deactivated"
      }))
      ERR_NOT_FOUND
    )
  )
)

(define-public (store-credential-pointer 
  (credential-id (string-ascii 64))
  (issuer principal)
  (schema-hash (string-ascii 64))
  (issuance-date uint)
  (expiry-date (optional uint))
  (verification-method (string-ascii 128))
  (metadata (string-ascii 256))
)
  (let ((credential-key { holder: tx-sender, credential-id: credential-id }))
    (match (map-get? credential-pointers credential-key)
      existing-credential ERR_ALREADY_EXISTS
      (ok (map-set credential-pointers credential-key {
        issuer: issuer,
        schema-hash: schema-hash,
        issuance-date: issuance-date,
        expiry-date: expiry-date,
        revoked: false,
        verification-method: verification-method,
        metadata: metadata
      }))
    )
  )
)

(define-public (revoke-credential (credential-id (string-ascii 64)))
  (let ((credential-key { holder: tx-sender, credential-id: credential-id }))
    (match (map-get? credential-pointers credential-key)
      existing-credential
      (ok (map-set credential-pointers credential-key (merge existing-credential { revoked: true })))
      ERR_NOT_FOUND
    )
  )
)

(define-public (grant-verifier-permission 
  (verifier principal)
  (permissions (list 10 (string-ascii 32)))
)
  (let ((current-block stacks-block-height))
    (ok (map-set verifier-permissions verifier {
      authorized: true,
      permissions: permissions,
      granted-by: tx-sender,
      granted-at: current-block
    }))
  )
)

(define-public (revoke-verifier-permission (verifier principal))
  (match (map-get? verifier-permissions verifier)
    existing-permission
    (if (is-eq tx-sender (get granted-by existing-permission))
      (ok (map-set verifier-permissions verifier (merge existing-permission { authorized: false })))
      ERR_NOT_AUTHORIZED
    )
    ERR_NOT_FOUND
  )
)

(define-public (verify-credential 
  (holder principal)
  (credential-id (string-ascii 64))
)
  (let 
    (
      (credential-key { holder: holder, credential-id: credential-id })
      (current-block stacks-block-height)
      (log-key { verifier: tx-sender, holder: holder, credential-id: credential-id, timestamp: current-block })
    )
    (match (map-get? verifier-permissions tx-sender)
      verifier-info
      (if (get authorized verifier-info)
        (match (map-get? credential-pointers credential-key)
          credential
          (let ((is-valid (and 
            (not (get revoked credential))
            (match (get expiry-date credential)
              expiry (< current-block expiry)
              true
            )
          )))
            (map-set verification-logs log-key {
              result: is-valid,
              reason: (if is-valid "valid" "expired-or-revoked")
            })
            (ok { 
              valid: is-valid,
              credential: credential
            })
          )
          (begin
            (map-set verification-logs log-key {
              result: false,
              reason: "not-found"
            })
            ERR_NOT_FOUND
          )
        )
        ERR_NOT_AUTHORIZED
      )
      ERR_NOT_AUTHORIZED
    )
  )
)

(define-read-only (get-did (holder principal))
  (map-get? dids holder)
)

(define-read-only (get-credential-pointer (holder principal) (credential-id (string-ascii 64)))
  (map-get? credential-pointers { holder: holder, credential-id: credential-id })
)

(define-read-only (get-verifier-permissions (verifier principal))
  (map-get? verifier-permissions verifier)
)

(define-read-only (get-verification-log 
  (verifier principal)
  (holder principal)
  (credential-id (string-ascii 64))
  (timestamp uint)
)
  (map-get? verification-logs { verifier: verifier, holder: holder, credential-id: credential-id, timestamp: timestamp })
)
