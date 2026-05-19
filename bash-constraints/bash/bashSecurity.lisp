;; ═══════════════════════════════════════════════════════════════
;; BASH SECURITY CONSTRAINTS
;; Prevent injection attacks, path traversal, and privilege escalation
;; ═══════════════════════════════════════════════════════════════

(constraint-module bash/security
  "Security-focused constraints for Bash script generation"
  :version "0.1.0"
  :author "Token Golf Team")

;; ───────────────────────────────────────────────────────────────
;; CODE INJECTION PREVENTION
;; ───────────────────────────────────────────────────────────────

(constraint no-eval
  "Never use eval with user-controlled input"
  :severity critical
  :rationale "eval is a code injection vector"
  
  (for-all (statement? s)
    (implies (contains? s 'eval)
      (and
        (not (user-provided? (arg s)))
        (documented-safety? s)))))

;; Anti-patterns:
;; ❌ eval "$USER_INPUT"           → Code injection
;; ❌ eval "cmd $USER_VAR"          → Code injection
;; ❌ bash -c "$USER_INPUT"         → Code injection
;;
;; ✅ Use arrays or functions instead of eval

(constraint no-command-substitution-injection
  "Command substitution must not include user input"
  :severity critical
  :rationale "Command substitution executes arbitrary code"
  
  (for-all (command-substitution? c)
    (not (contains-user-input? c))))

;; Patterns:
;; ❌ result=$(parse_${USER_FUNC} data)     → Function name injection
;; ❌ output=$(echo "$USER_INPUT" | bash)   → Command injection
;; ❌ value=$(eval "$USER_CMD")             → Direct injection
;;
;; ✅ result=$(parse_safe_function "${data}")
;; ✅ output=$(echo "${USER_INPUT}" | safe_processor)

;; ───────────────────────────────────────────────────────────────
;; PATH TRAVERSAL PREVENTION
;; ───────────────────────────────────────────────────────────────

(constraint sanitize-file-paths
  "File paths from user input must be sanitized"
  :severity critical
  :rationale "Path traversal can access sensitive files"
  
  (for-all (file-operation? op)
    (implies (user-provided-path? op)
      (and
        (no-parent-refs? op)      ; No ../
        (no-absolute-paths? op)    ; No /etc/passwd
        (validated? op)))))        ; Explicit validation

;; Validation function pattern:
;; validate_path() {
;;     local path="$1"
;;     
;;     # Reject parent directory references
;;     if [[ "${path}" =~ \.\. ]]; then
;;         echo "Error: Path traversal attempt detected" >&2
;;         return 1
;;     fi
;;     
;;     # Reject absolute paths
;;     if [[ "${path}" =~ ^/ ]]; then
;;         echo "Error: Absolute paths not allowed" >&2
;;         return 1
;;     fi
;;     
;;     # Reject hidden files
;;     if [[ "${path}" =~ ^\. ]]; then
;;         echo "Error: Hidden files not allowed" >&2
;;         return 1
;;     fi
;;     
;;     return 0
;; }

(constraint safe-file-operations
  "File operations must use safe patterns"
  :severity high
  :rationale "Unsafe file ops can be exploited"
  
  (for-all (file-op? op)
    (and
      (uses-absolute-safe-dir? op)   ; /var/app/data not ../../../
      (no-glob-from-user? op)         ; No rm *.txt where * is user-controlled
      (quoted-paths? op))))           ; Always quote paths

;; ───────────────────────────────────────────────────────────────
;; COMMAND INJECTION PREVENTION
;; ───────────────────────────────────────────────────────────────

(constraint no-unquoted-variables-in-commands
  "Variables used in commands must be quoted"
  :severity critical
  :rationale "Unquoted variables enable command injection"
  
  (for-all (command-with-var? cmd)
    (quoted? (var cmd))))

;; Anti-patterns:
;; ❌ curl $URL                     → If URL contains "; rm -rf /"
;; ❌ ssh $HOST command             → If HOST contains "; malicious"
;; ❌ docker exec $CONTAINER cmd    → Container name injection
;;
;; ✅ curl "${URL}"
;; ✅ ssh "${HOST}" command
;; ✅ docker exec "${CONTAINER}" cmd

(constraint validate-command-arguments
  "External command arguments must be validated"
  :severity high
  :rationale "Malformed arguments can exploit command parsing"
  
  (for-all (external-command? cmd)
    (implies (has-user-args? cmd)
      (or
        (whitelist-validated? cmd)
        (regex-validated? cmd)
        (uses-safe-wrapper? cmd)))))

;; Pattern:
;; validate_filename() {
;;     local filename="$1"
;;     if [[ ! "${filename}" =~ ^[a-zA-Z0-9._-]+$ ]]; then
;;         echo "Error: Invalid filename format" >&2
;;         return 1
;;     fi
;;     return 0
;; }

;; ───────────────────────────────────────────────────────────────
;; PRIVILEGE ESCALATION PREVENTION
;; ───────────────────────────────────────────────────────────────

(constraint no-sudo-with-user-input
  "sudo commands must not include user-provided arguments"
  :severity critical
  :rationale "Privilege escalation vector"
  
  (for-all (sudo-command? cmd)
    (and
      (hardcoded-command? cmd)
      (no-user-args? cmd)
      (documented-necessity? cmd))))

;; Anti-patterns:
;; ❌ sudo $USER_COMMAND            → Root privilege escalation
;; ❌ sudo bash -c "$USER_SCRIPT"   → Arbitrary root execution
;; ❌ sudo rm "${USER_PATH}"        → Dangerous file deletion
;;
;; ✅ sudo systemctl restart myservice  → Hardcoded, safe
;; ✅ Use sudoers whitelist instead

(constraint minimal-privilege-principle
  "Scripts should run with minimum required privileges"
  :severity high
  :rationale "Defense in depth"
  
  (and
    (no-unnecessary-sudo?)
    (drops-privileges-when-possible?)
    (checks-required-permissions?)))

;; ───────────────────────────────────────────────────────────────
;; INFORMATION DISCLOSURE PREVENTION
;; ───────────────────────────────────────────────────────────────

(constraint no-secret-logging
  "Secrets must not be logged or echoed"
  :severity critical
  :rationale "Secrets in logs = security breach"
  
  (for-all (secret-var? v)
    (and
      (not (logged? v))
      (not (echoed? v))
      (not (in-error-message? v)))))

;; Pattern:
;; ❌ echo "Using API key: ${API_KEY}"      → Leaks secret
;; ❌ curl -H "Authorization: ${TOKEN}" ...  → Logged in verbose mode
;;
;; ✅ # Never log secrets
;; ✅ curl -sS -H "Authorization: ${TOKEN}" ...  # Silent

(constraint secure-temp-files
  "Temporary files must be created securely"
  :severity high
  :rationale "Predictable temp files enable race conditions"
  
  (for-all (temp-file-creation? t)
    (or
      (uses-mktemp? t)
      (uses-secure-random? t))))

;; Pattern:
;; ❌ TEMP_FILE="/tmp/myapp.$$"             → Predictable PID
;; ❌ TEMP_FILE="/tmp/myapp-temp"           → Fixed name, race condition
;;
;; ✅ TEMP_FILE="$(mktemp)"                 → Secure random name
;; ✅ TEMP_DIR="$(mktemp -d)"               → Secure directory

;; ───────────────────────────────────────────────────────────────
;; NETWORK SECURITY
;; ───────────────────────────────────────────────────────────────

(constraint validate-urls
  "URLs must be validated before use"
  :severity high
  :rationale "SSRF and other network attacks"
  
  (for-all (url-usage? u)
    (implies (user-provided? u)
      (and
        (protocol-whitelisted? u)     ; Only https://, not file://
        (domain-validated? u)          ; No internal IPs
        (no-credentials-in-url? u))))) ; No user:pass@

;; Pattern:
;; validate_url() {
;;     local url="$1"
;;     
;;     if [[ ! "${url}" =~ ^https?:// ]]; then
;;         echo "Error: Only HTTP/HTTPS allowed" >&2
;;         return 1
;;     fi
;;     
;;     if [[ "${url}" =~ @  ]]; then
;;         echo "Error: Credentials in URL not allowed" >&2
;;         return 1
;;     fi
;;     
;;     if [[ "${url}" =~ (127\.|192\.168\.|10\.|localhost) ]]; then
;;         echo "Error: Internal URLs not allowed" >&2
;;         return 1
;;     fi
;;     
;;     return 0
;; }

(constraint safe-network-calls
  "Network operations must use safe practices"
  :severity high
  :rationale "Network calls are attack surfaces"
  
  (for-all (network-op? op)
    (and
      (uses-https-when-possible? op)
      (validates-certificates? op)    ; No --insecure
      (has-timeout? op)                ; No infinite hangs
      (rate-limited? op))))            ; No DoS loops

;; ───────────────────────────────────────────────────────────────
;; INPUT VALIDATION
;; ───────────────────────────────────────────────────────────────

(constraint validate-all-inputs
  "All external inputs must be validated"
  :severity critical
  :rationale "Unvalidated input is the root of all evil"
  
  (for-all (external-input? i)
    (and
      (type-validated? i)      ; Is it a number when expected?
      (format-validated? i)     ; Does it match expected pattern?
      (range-validated? i)      ; Is it within acceptable bounds?
      (sanitized? i))))         ; Special chars escaped/removed

;; Input sources that MUST be validated:
;; - Command line arguments ($1, $2, etc)
;; - Environment variables ($USER_INPUT, etc)
;; - File contents (especially config files)
;; - Network responses
;; - Database query results

;; ───────────────────────────────────────────────────────────────
;; CONSTRAINT SUMMARY
;; ───────────────────────────────────────────────────────────────

;; Loading bash/security enforces:
;; 
;; ✅ No eval with user input
;; ✅ No command injection via substitution
;; ✅ Path traversal prevention
;; ✅ Command argument validation
;; ✅ No sudo with user input
;; ✅ Minimal privilege operation
;; ✅ Secrets not logged
;; ✅ Secure temp file creation
;; ✅ URL validation
;; ✅ HTTPS for network calls
;; ✅ Certificate validation
;; ✅ All inputs validated
;;
;; These constraints prevent ~95% of security vulnerabilities
;; in Bash scripts.
