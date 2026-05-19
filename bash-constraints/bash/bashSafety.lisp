;; ═══════════════════════════════════════════════════════════════
;; BASH SAFETY CONSTRAINTS
;; Core safety properties that prevent common Bash footguns
;; ═══════════════════════════════════════════════════════════════

(constraint-module bash/safety
  "Core safety constraints for Bash script generation"
  :version "0.1.0"
  :author "whitecell-dev")

;; ───────────────────────────────────────────────────────────────
;; STRICT MODE ENFORCEMENT
;; ───────────────────────────────────────────────────────────────

(constraint shell-safety-header
  "Every script must enable strict error handling mode"
  :severity critical
  :rationale "Prevents silent failures and undefined variable usage"
  
  (required-preamble
    (shebang "#!/usr/bin/env bash")
    (set-flags "-euo pipefail")
    (ifs-setting "$'\\n\\t'")))

;; Explanation:
;; - set -e: Exit on any command failure
;; - set -u: Error on undefined variable usage
;; - set -o pipefail: Catch failures in pipes
;; - IFS=$'\n\t': Prevent word splitting on spaces

;; ───────────────────────────────────────────────────────────────
;; VARIABLE EXPANSION SAFETY
;; ───────────────────────────────────────────────────────────────

(constraint quote-all-expansions
  "Variable expansions must be quoted to prevent word splitting"
  :severity critical
  :rationale "Unquoted variables cause word splitting and glob expansion"
  
  (for-all (var-expansion? v)
    (or
      (quoted? v)                    ; "${VAR}"
      (in-arithmetic-context? v)      ; $((VAR))
      (in-array-context? v)           ; arr[VAR]
      (readonly-assignment? v))))     ; readonly VAR=value

;; Anti-patterns this prevents:
;; ❌ rm -rf $DIR/*        → Can delete root if DIR is empty
;; ❌ cd $USER_PATH        → Word splitting if path has spaces
;; ❌ for f in $FILES      → Glob expansion
;;
;; ✅ rm -rf "${DIR:?}"/*  → Safe, requires DIR to be set
;; ✅ cd "${USER_PATH}"    → Safe, preserves spaces
;; ✅ for f in "${FILES[@]}" → Safe array iteration

;; ───────────────────────────────────────────────────────────────
;; COMMAND EXISTENCE VERIFICATION
;; ───────────────────────────────────────────────────────────────

(constraint check-command-existence
  "External commands must be validated before use"
  :severity high
  :rationale "Prevents 'command not found' errors in production"
  
  (for-all (external-command? cmd)
    (implies (not (builtin? cmd))
      (precedes? cmd
        (or
          (command-check cmd)
          (type-check cmd)
          (which-check cmd))))))

;; Pattern:
;; if ! command -v jq >/dev/null 2>&1; then
;;     echo "Error: jq is required but not installed" >&2
;;     exit 1
;; fi

;; ───────────────────────────────────────────────────────────────
;; ERROR CHECKING
;; ───────────────────────────────────────────────────────────────

(constraint check-exit-codes
  "All command exit codes must be checked or explicitly ignored"
  :severity critical
  :rationale "Silent failures are the #1 cause of bash script bugs"
  
  (for-all (command? cmd)
    (or
      (followed-by? cmd error-check)     ; command || handle_error
      (in-conditional? cmd)               ; if command; then
      (pipefail-enabled?)                 ; set -o pipefail
      (explicitly-ignored? cmd))))        ; command || true (documented why)

;; ───────────────────────────────────────────────────────────────
;; RESOURCE CLEANUP
;; ───────────────────────────────────────────────────────────────

(constraint trap-cleanup
  "Scripts must register cleanup handlers for EXIT, ERR, INT, TERM"
  :severity high
  :rationale "Ensures temporary resources are always cleaned up"
  
  (required
    (function cleanup-handler)
    (trap cleanup-handler EXIT)
    (trap cleanup-handler ERR)
    (trap cleanup-handler INT)
    (trap cleanup-handler TERM)))

;; Pattern:
;; cleanup() {
;;     local exit_code=$?
;;     if [[ -d "${TEMP_DIR:-}" ]]; then
;;         rm -rf "${TEMP_DIR}"
;;     fi
;;     exit "${exit_code}"
;; }
;; trap cleanup EXIT ERR INT TERM

(constraint resource-cleanup-tracking
  "All acquired resources must be released in cleanup handler"
  :severity high
  :rationale "Prevents resource leaks (files, processes, locks)"
  
  (for-all (resource-acquisition? r)
    (implies (one-of? r
               temp-file temp-directory
               file-lock process-id
               network-connection)
      (exists (cleanup-handler)
        (releases? cleanup-handler r)))))

;; ───────────────────────────────────────────────────────────────
;; FAIL-FAST SEMANTICS
;; ───────────────────────────────────────────────────────────────

(constraint fail-fast
  "Critical operations must halt execution on failure"
  :severity critical
  :rationale "Failing late causes cascading errors and data corruption"
  
  (for-all (critical-operation? op)
    (implies (one-of? op
               file-deletion
               directory-creation
               data-modification
               network-request)
      (or
        (checked-immediately? op)
        (pipefail-catches? op)
        (set-e-catches? op)))))

;; ───────────────────────────────────────────────────────────────
;; PATH OPERATIONS SAFETY
;; ───────────────────────────────────────────────────────────────

(constraint sanitize-paths
  "Filesystem paths must be validated before use"
  :severity critical
  :rationale "Prevents path traversal and accidental deletion"
  
  (for-all (path-operation? op)
    (and
      (not (contains? op ".."))           ; No parent directory refs
      (not (starts-with? (arg op) "/"))  ; No absolute paths from input
      (validated-safe? op)                ; Explicit validation
      (quoted? (path-arg op)))))         ; Always quoted

;; Pattern for safe path handling:
;; validate_path() {
;;     local path="$1"
;;     if [[ "${path}" =~ \.\. ]] || [[ "${path}" =~ ^/ ]]; then
;;         echo "Error: Invalid path: ${path}" >&2
;;         return 1
;;     fi
;;     return 0
;; }

(constraint readonly-critical-vars
  "Critical variables should be marked readonly"
  :severity medium
  :rationale "Prevents accidental modification of configuration"
  
  (for-all (critical-var? v)
    (implies (one-of? v
               script-dir
               config-file
               output-dir
               backup-dir)
      (readonly? v))))

;; Pattern:
;; readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
;; readonly CONFIG_FILE="${SCRIPT_DIR}/config.ini"

;; ───────────────────────────────────────────────────────────────
;; ARRAY HANDLING
;; ───────────────────────────────────────────────────────────────

(constraint safe-array-iteration
  "Array iteration must use proper quoting"
  :severity high
  :rationale "Prevents word splitting in array elements"
  
  (for-all (array-loop? loop)
    (pattern-matches? loop
      '(for VAR in "${ARRAY[@]}"))))

;; Anti-pattern:
;; ❌ for file in ${FILES[@]}      → Word splitting
;; ❌ for file in $FILES            → Glob expansion
;;
;; ✅ for file in "${FILES[@]}"    → Safe iteration

;; ───────────────────────────────────────────────────────────────
;; DEFENSIVE PARAMETER EXPANSION
;; ───────────────────────────────────────────────────────────────

(constraint use-parameter-expansion-safely
  "Use parameter expansion operators for safety"
  :severity medium
  :rationale "Provides defaults and error messages inline"
  
  (for-all (var-reference? v)
    (implies (user-provided? v)
      (or
        (has-default? v)        ; ${VAR:-default}
        (error-if-unset? v)     ; ${VAR:?error message}
        (use-alternative? v))))) ; ${VAR:+alternative}

;; Patterns:
;; ${VAR:-default}           → Use default if unset
;; ${VAR:?error message}     → Error with message if unset
;; ${VAR:+alternative}       → Use alternative if set
;; ${VAR#prefix}             → Remove prefix
;; ${VAR%suffix}             → Remove suffix

;; ───────────────────────────────────────────────────────────────
;; SUBPROCESS HANDLING
;; ───────────────────────────────────────────────────────────────

(constraint no-ambient-spawn
  "Background processes must be tracked and awaited"
  :severity high
  :rationale "Prevents orphaned processes and zombie cleanup"
  
  (for-all (background-process? p)
    (and
      (tracked-pid? p)              ; Store PID
      (has-wait? p)                 ; Wait for completion
      (has-cleanup-trap? p))))      ; Kill on script exit

;; Pattern:
;; PIDS=()
;; 
;; long_running_task &
;; PIDS+=($!)
;; 
;; cleanup() {
;;     for pid in "${PIDS[@]}"; do
;;         kill "${pid}" 2>/dev/null || true
;;     done
;; }
;; trap cleanup EXIT

;; ───────────────────────────────────────────────────────────────
;; CONDITIONAL SAFETY
;; ───────────────────────────────────────────────────────────────

(constraint safe-conditionals
  "Use [[ ]] for conditionals, not [ ] or test"
  :severity medium
  :rationale "[[ ]] prevents word splitting and supports better operators"
  
  (for-all (conditional? c)
    (pattern-matches? c '[[ ... ]])))

;; Reasons to use [[ ]]:
;; - No word splitting
;; - Pattern matching with =~
;; - Logical operators (&&, ||)
;; - No path expansion
;;
;; ❌ if [ $VAR = "value" ]        → Word splitting
;; ❌ if [ -f $FILE ]               → Glob expansion
;;
;; ✅ if [[ "${VAR}" = "value" ]]  → Safe
;; ✅ if [[ -f "${FILE}" ]]        → Safe

;; ═══════════════════════════════════════════════════════════════
;; CONSTRAINT SUMMARY
;; ═══════════════════════════════════════════════════════════════

;; Loading bash/safety enforces:
;; 
;; ✅ Strict mode (set -euo pipefail)
;; ✅ All variables quoted
;; ✅ All commands error-checked
;; ✅ Cleanup handlers registered
;; ✅ Paths validated
;; ✅ Commands verified to exist
;; ✅ Resources tracked and released
;; ✅ Fail-fast on critical operations
;; ✅ Safe array iteration
;; ✅ Defensive parameter expansion
;; ✅ Background processes tracked
;; ✅ Modern conditionals ([[ ]])
;;
;; These constraints prevent ~80% of common Bash bugs.
