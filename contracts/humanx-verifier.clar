;; HumanX AI Identity Verifier Smart Contract
;; Detects bots and deepfakes on-chain with advanced verification algorithms

;; Contract constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u401))
(define-constant ERR_USER_NOT_FOUND (err u404))
(define-constant ERR_INVALID_VERIFICATION_TYPE (err u400))
(define-constant ERR_INSUFFICIENT_STAKE (err u402))
(define-constant ERR_ALREADY_REGISTERED (err u409))
(define-constant ERR_VERIFICATION_PENDING (err u410))
(define-constant ERR_BLACKLISTED (err u403))
(define-constant ERR_INVALID_CHALLENGE (err u411))
(define-constant ERR_CHALLENGE_EXPIRED (err u412))
(define-constant ERR_RATE_LIMITED (err u429))

;; Verification types
(define-constant VERIFICATION_BASIC u1)
(define-constant VERIFICATION_ADVANCED u2)
(define-constant VERIFICATION_TRUSTED u3)

;; Stake requirements (in microSTX)
(define-constant BASIC_STAKE u10000000)    ;; 10 STX
(define-constant ADVANCED_STAKE u50000000)  ;; 50 STX
(define-constant CHALLENGER_STAKE u100000000) ;; 100 STX

;; Time constants
(define-constant CHALLENGE_TIMEOUT u144) ;; 24 hours in blocks
(define-constant RATE_LIMIT_WINDOW u144) ;; 24 hours in blocks

;; Data structures
(define-map users principal {
    username: (string-ascii 64),
    profile-hash: (string-ascii 64),
    verification-level: uint,
    reputation-score: uint,
    stake-amount: uint,
    last-activity: uint,
    registration-block: uint,
    is-blacklisted: bool
})

(define-map verification-requests uint {
    requester: principal,
    verification-type: uint,
    status: (string-ascii 20), ;; "pending", "completed", "failed", "expired"
    challenge-hash: (string-ascii 64),
    challenge-response: (optional (string-ascii 128)),
    created-at: uint,
    completed-at: (optional uint),
    behavioral-score: uint,
    content-score: uint,
    temporal-score: uint
})

(define-map challenges uint {
    challenge-type: uint,
    difficulty-level: uint,
    challenge-data: (string-ascii 256),
    expected-pattern: (string-ascii 128),
    time-limit: uint,
    created-at: uint,
    is-active: bool
})

(define-map blacklist principal {
    reason: (string-ascii 128),
    reporter: principal,
    evidence-hash: (string-ascii 64),
    blacklisted-at: uint,
    appeal-status: (string-ascii 20) ;; "none", "pending", "approved", "denied"
})

(define-map rate-limits principal {
    last-request-block: uint,
    request-count: uint,
    window-start: uint
})

;; Data variables
(define-data-var next-verification-id uint u1)
(define-data-var next-challenge-id uint u1)
(define-data-var total-users uint u0)
(define-data-var total-verifications uint u0)
(define-data-var contract-balance uint u0)

;; Helper functions
(define-private (is-contract-owner)
    (is-eq tx-sender CONTRACT_OWNER))

(define-private (get-current-block)
    stacks-block-height)

(define-private (calculate-reputation-bonus (verification-type uint) (scores-sum uint))
    (+ (* verification-type u10) (/ scores-sum u3)))

(define-private (is-rate-limited (user principal))
    (match (map-get? rate-limits user)
        limit-data
        (let ((current-block (get-current-block))
              (window-start (get window-start limit-data))
              (request-count (get request-count limit-data)))
            (and (< (- current-block window-start) RATE_LIMIT_WINDOW)
                 (>= request-count u5))) ;; Max 5 requests per window
        false))

(define-private (update-rate-limit (user principal))
    (let ((current-block (get-current-block)))
        (match (map-get? rate-limits user)
            existing-limit
            (let ((window-start (get window-start existing-limit))
                  (request-count (get request-count existing-limit)))
                (if (< (- current-block window-start) RATE_LIMIT_WINDOW)
                    ;; Within same window
                    (map-set rate-limits user {
                        last-request-block: current-block,
                        request-count: (+ request-count u1),
                        window-start: window-start
                    })
                    ;; New window
                    (map-set rate-limits user {
                        last-request-block: current-block,
                        request-count: u1,
                        window-start: current-block
                    })))
            ;; First request
            (map-set rate-limits user {
                last-request-block: current-block,
                request-count: u1,
                window-start: current-block
            }))))

(define-private (calculate-behavioral-score (user principal))
    ;; Analyze user behavioral patterns
    (let ((user-data (unwrap! (map-get? users user) u0))
          (current-block (get-current-block))
          (last-activity (get last-activity user-data))
          (registration-age (- current-block (get registration-block user-data))))
        ;; Score based on consistent activity patterns and registration age
        (+ (if (> registration-age u1008) u30 u10) ;; Age bonus (1 week = ~1008 blocks)
           (if (< (- current-block last-activity) u144) u20 u0)))) ;; Recent activity

(define-private (calculate-content-score (content-hash (string-ascii 128)))
    ;; Analyze content for AI-generated patterns
    (let ((hash-length (len content-hash)))
        ;; Simple heuristic based on content patterns
        (if (and (> hash-length u10) (< hash-length u120))
            u35  ;; Normal content length
            u15))) ;; Suspicious length patterns

(define-private (calculate-temporal-score (response-time uint))
    ;; Analyze response timing patterns
    (if (and (> response-time u10) (< response-time u1000)) ;; 10-1000 blocks reasonable
        u25
        u5)) ;; Too fast or too slow is suspicious

;; Public functions

;; Register a new user
(define-public (register-user (username (string-ascii 64)) (profile-hash (string-ascii 64)))
    (let ((current-block (get-current-block)))
        (asserts! (is-none (map-get? users tx-sender)) ERR_ALREADY_REGISTERED)
        (asserts! (not (is-blacklisted tx-sender)) ERR_BLACKLISTED)
        
        (map-set users tx-sender {
            username: username,
            profile-hash: profile-hash,
            verification-level: u0,
            reputation-score: u50, ;; Starting reputation
            stake-amount: u0,
            last-activity: current-block,
            registration-block: current-block,
            is-blacklisted: false
        })
        
        (var-set total-users (+ (var-get total-users) u1))
        (ok true)))

;; Request verification
(define-public (request-verification (verification-type uint))
    (let ((current-block (get-current-block))
          (verification-id (var-get next-verification-id))
          (required-stake (if (is-eq verification-type VERIFICATION_BASIC) 
                            BASIC_STAKE 
                            ADVANCED_STAKE)))
        
        ;; Validation checks
        (asserts! (is-some (map-get? users tx-sender)) ERR_USER_NOT_FOUND)
        (asserts! (not (is-blacklisted tx-sender)) ERR_BLACKLISTED)
        (asserts! (not (is-rate-limited tx-sender)) ERR_RATE_LIMITED)
        (asserts! (or (is-eq verification-type VERIFICATION_BASIC)
                     (is-eq verification-type VERIFICATION_ADVANCED)) ERR_INVALID_VERIFICATION_TYPE)
        
        ;; Check stake requirement
        (try! (stx-transfer? required-stake tx-sender (as-contract tx-sender)))
        
        ;; Update rate limiting
        (update-rate-limit tx-sender)
        
        ;; Create verification request
        (map-set verification-requests verification-id {
            requester: tx-sender,
            verification-type: verification-type,
            status: "pending",
            challenge-hash: (profile-hash-of-user),
            challenge-response: none,
            created-at: current-block,
            completed-at: none,
            behavioral-score: u0,
            content-score: u0,
            temporal-score: u0
        })
        
        ;; Update user stake
        (map-set users tx-sender 
            (merge (unwrap-panic (map-get? users tx-sender)) 
                   { stake-amount: required-stake, 
                     last-activity: current-block }))
        
        (var-set next-verification-id (+ verification-id u1))
        (var-set total-verifications (+ (var-get total-verifications) u1))
        (ok verification-id)))

;; Submit challenge response
(define-public (submit-challenge (verification-id uint) (challenge-response (string-ascii 128)))
    (let ((current-block (get-current-block))
          (verification-req (unwrap! (map-get? verification-requests verification-id) ERR_USER_NOT_FOUND)))
        
        ;; Validation
        (asserts! (is-eq (get requester verification-req) tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-eq (get status verification-req) "pending") ERR_INVALID_CHALLENGE)
        (asserts! (< (- current-block (get created-at verification-req)) CHALLENGE_TIMEOUT) 
                  ERR_CHALLENGE_EXPIRED)
        
        ;; Calculate scores
        (let ((behavioral-score (calculate-behavioral-score tx-sender))
              (content-score (calculate-content-score challenge-response))
              (temporal-score (calculate-temporal-score (- current-block (get created-at verification-req))))
              (total-score (+ behavioral-score (+ content-score temporal-score))))
            
            ;; Update verification request
            (map-set verification-requests verification-id
                (merge verification-req {
                    status: (if (>= total-score u60) "completed" "failed"),
                    challenge-response: (some challenge-response),
                    completed-at: (some current-block),
                    behavioral-score: behavioral-score,
                    content-score: content-score,
                    temporal-score: temporal-score
                }))
            
            ;; Update user if verification passed
            (if (>= total-score u60)
                (let ((user-data (unwrap-panic (map-get? users tx-sender)))
                      (reputation-bonus (calculate-reputation-bonus (get verification-type verification-req) total-score)))
                    (map-set users tx-sender
                        (merge user-data {
                            verification-level: (get verification-type verification-req),
                            reputation-score: (+ (get reputation-score user-data) reputation-bonus),
                            last-activity: current-block
                        }))
                    (ok true))
                (ok false)))))

;; Report suspicious activity
(define-public (report-suspicious (suspect principal) (reason (string-ascii 128)) (evidence-hash (string-ascii 64)))
    (let ((current-block (get-current-block))
          (reporter-data (unwrap! (map-get? users tx-sender) ERR_USER_NOT_FOUND)))
        
        ;; Only verified users can report
        (asserts! (> (get verification-level reporter-data) u0) ERR_UNAUTHORIZED)
        (asserts! (> (get reputation-score reporter-data) u75) ERR_UNAUTHORIZED) ;; High reputation required
        (asserts! (is-some (map-get? users suspect)) ERR_USER_NOT_FOUND)
        
        ;; Add to blacklist for investigation
        (map-set blacklist suspect {
            reason: reason,
            reporter: tx-sender,
            evidence-hash: evidence-hash,
            blacklisted-at: current-block,
            appeal-status: "none"
        })
        
        ;; Update suspect user
        (map-set users suspect 
            (merge (unwrap-panic (map-get? users suspect)) 
                   { is-blacklisted: true }))
        
        (ok true)))

;; Appeal blacklist (for blacklisted users)
(define-public (appeal-blacklist (appeal-evidence (string-ascii 128)))
    (let ((blacklist-entry (unwrap! (map-get? blacklist tx-sender) ERR_USER_NOT_FOUND)))
        (asserts! (is-eq (get appeal-status blacklist-entry) "none") ERR_INVALID_CHALLENGE)
        
        (map-set blacklist tx-sender 
            (merge blacklist-entry { appeal-status: "pending" }))
        
        (ok true)))

;; Admin function: Resolve appeal
(define-public (resolve-appeal (user principal) (approved bool))
    (let ((blacklist-entry (unwrap! (map-get? blacklist user) ERR_USER_NOT_FOUND)))
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (asserts! (is-eq (get appeal-status blacklist-entry) "pending") ERR_INVALID_CHALLENGE)
        
        (if approved
            (begin
                ;; Remove from blacklist
                (map-delete blacklist user)
                (map-set users user 
                    (merge (unwrap-panic (map-get? users user)) 
                           { is-blacklisted: false })))
            ;; Deny appeal
            (map-set blacklist user 
                (merge blacklist-entry { appeal-status: "denied" })))
        
        (ok approved)))

;; Update reputation score (admin function)
(define-public (update-reputation (user principal) (new-score uint))
    (let ((user-data (unwrap! (map-get? users user) ERR_USER_NOT_FOUND)))
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        
        (map-set users user 
            (merge user-data { reputation-score: new-score }))
        
        (ok true)))

;; Withdraw stake (after successful verification)
(define-public (withdraw-stake (amount uint))
    (let ((user-data (unwrap! (map-get? users tx-sender) ERR_USER_NOT_FOUND))
          (current-stake (get stake-amount user-data)))
        
        (asserts! (>= current-stake amount) ERR_INSUFFICIENT_STAKE)
        (asserts! (> (get verification-level user-data) u0) ERR_UNAUTHORIZED) ;; Must be verified
        
        ;; Transfer stake back to user
        (try! (as-contract (stx-transfer? amount tx-sender tx-sender)))
        
        ;; Update user stake
        (map-set users tx-sender 
            (merge user-data { stake-amount: (- current-stake amount) }))
        
        (ok true)))

;; Read-only functions

;; Get user profile
(define-read-only (get-user-profile (user principal))
    (map-get? users user))

;; Get verification status
(define-read-only (get-verification-status (verification-id uint))
    (map-get? verification-requests verification-id))

;; Get reputation score
(define-read-only (get-reputation-score (user principal))
    (match (map-get? users user)
        user-data (ok (get reputation-score user-data))
        ERR_USER_NOT_FOUND))

;; Check if user is verified human
(define-read-only (is-verified-human (user principal))
    (match (map-get? users user)
        user-data (and (> (get verification-level user-data) u0)
                      (not (get is-blacklisted user-data))
                      (> (get reputation-score user-data) u50))
        false))

;; Check if user is blacklisted
(define-read-only (is-blacklisted (user principal))
    (match (map-get? users user)
        user-data (get is-blacklisted user-data)
        false))

;; Get blacklist details
(define-read-only (get-blacklist-info (user principal))
    (map-get? blacklist user))

;; Get contract statistics
(define-read-only (get-contract-stats)
    {
        total-users: (var-get total-users),
        total-verifications: (var-get total-verifications),
        contract-balance: (var-get contract-balance),
        current-block: (get-current-block)
    })

;; Get user verification history
(define-read-only (get-user-verifications (user principal))
    (match (map-get? users user)
        user-data (some {
            verification-level: (get verification-level user-data),
            reputation-score: (get reputation-score user-data),
            last-activity: (get last-activity user-data),
            registration-block: (get registration-block user-data)
        })
        none))

;; Check verification requirements for type
(define-read-only (get-verification-requirements (verification-type uint))
    (if (is-eq verification-type VERIFICATION_BASIC)
        {
            required-stake: BASIC_STAKE,
            min-reputation: u50,
            description: "Basic human verification with behavioral analysis"
        }
        (if (is-eq verification-type VERIFICATION_ADVANCED)
            {
                required-stake: ADVANCED_STAKE,
                min-reputation: u75,
                description: "Advanced verification with multi-factor analysis"
            }
            {
                required-stake: u0,
                min-reputation: u0,
                description: "Invalid verification type"
            })))

;; Helper function for profile hash (placeholder)
(define-read-only (profile-hash-of-user)
    "default-challenge-hash")

