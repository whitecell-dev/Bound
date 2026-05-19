;; ═══════════════════════════════════════════════════════════════
;; ZSH SAFETY CONSTRAINTS
;; Core safety properties for Zsh script generation
;; ═══════════════════════════════════════════════════════════════

(constraint-module zsh/safety
  "Core safety constraints for Zsh script generation"
  :version "0.1.0"
  :author "whitecell-dev"
  :extends "bash/safety")

;; ───────────────────────────────────────────────────────────────
;; ZSH STRICT MODE (Different from Bash!)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-strict-mode
  "Zsh-specific strict error handling"
  :severity critical
  :rationale "Zsh has different strict mode options than Bash"
  
  (required-preamble
    (shebang "#!/usr/bin/env zsh")
    (set-flags "-euo pipefail")
    (emulate "zsh")  ; Ensure zsh behavior, not sh emulation
    (setopt "NO_UNSET")      ; Same as set -u
    (setopt "ERR_EXIT")      ; Same as set -e
    (setopt "ERR_RETURN")    ; Functions return on error
    (setopt "PIPE_FAIL")))   ; Same as set -o pipefail

;; Additional Zsh-specific safety options:
;; - NO_CLOBBER: Prevent > redirection from overwriting files
;; - LOCAL_OPTIONS: Local options in functions don't leak
;; - LOCAL_TRAPS: Local traps in functions don't leak
;; - MONITOR: Enable job control

;; ───────────────────────────────────────────────────────────────
;; ZSH ARRAY HANDLING (Different indexing!)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-array-indexing
  "Zsh arrays start at 1, not 0. Handle carefully."
  :severity high
  :rationale "This is the #1 bug for Bash → Zsh converts"
  
  (for-all (array-index? idx)
    (implies (integer? idx)
      (>= idx 1))))

;; Zsh arrays:
;; arr=(a b c)        # 3 elements
;; echo $arr[1]       # "a" (not $arr[0]!)
;; echo $arr[-1]      # "c" (negative indexing works)
;; echo ${arr[@]:0:1} # Still works with 0 in substring syntax

(constraint zsh-array-iteration
  "Zsh array iteration differs from Bash"
  :severity high
  :rationale "for i in ${arr[@]} works but has nuances"
  
  (for-all (array-loop? loop)
    (or
      (pattern-matches? loop '(for VAR in "${ARRAY[@]}")))   ; Bash-compatible
      (pattern-matches? loop '(for VAR in ${ARRAY})))        ; Zsh-native
      (pattern-matches? loop '(for VAR in ${ARRAY[@]})))))   ; Also works

;; Best practice for Zsh:
;; for item in "${array[@]}"; do
;;     echo "Item: $item"
;; done

;; ───────────────────────────────────────────────────────────────
;; ZSH QUOTING (More permissive but risky)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-quoting
  "Zsh is more permissive but quoting still matters"
  :severity high
  :rationale "Zsh doesn't require quotes as often, but they're still safer"
  
  (for-all (variable-expansion? v)
    (implies (one-of? v
               (contains-whitespace? v)
               (contains-glob-chars? v)
               (user-provided? v))
      (quoted? v))))

;; Zsh doesn't word-split by default (unlike Bash)
;; But QUOTING STILL MATTERS for:
;; - User input
;; - Paths with spaces
;; - Glob characters (* ? [])
;; - Empty strings

;; ───────────────────────────────────────────────────────────────
;; ZSH CONDITIONALS (Different syntax options)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-conditionals
  "Zsh supports [[ ]] and ( ) with different semantics"
  :severity medium
  :rationale "[[ ]] is safer and consistent with Bash"
  
  (for-all (conditional? c)
    (pattern-matches? c '[[ ... ]])))   ; Prefer [[ ]] over [ ] or (( ))

;; Zsh conditionals:
;; [[ cond ]]   → POSIX-compatible, safest
;; [ cond ]     → Legacy, word splits
;; (( expr ))   → Arithmetic only
;; ( cond )     → Subshell, avoid for simple tests

;; ───────────────────────────────────────────────────────────────
;; ZSH GLOB EXPANSION (More powerful, more dangerous)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-glob-safety
  "Zsh globs are more powerful but can be dangerous"
  :severity high
  :rationale "Zsh can recursively glob and negate patterns"
  
  (for-all (glob-expression? g)
    (and
      (not (contains? g "**"))      ; Recursive glob (can be massive)
      (not (contains? g "^"))       ; Negation
      (not (contains? g "~")))))    ; Exclusion

;; Safe globbing:
;; ❌ rm -rf **/*.tmp   → Could delete unexpected files
;; ❌ ls ^*.txt         → Negation can be confusing
;; ❌ echo *.txt~*.bak  → Exclusion syntax
;;
;; ✅ rm -f *.tmp       → Simple glob only

;; ───────────────────────────────────────────────────────────────
;; ZSH PARAMETER EXPANSION (Extended features)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-safe-parameter-expansion
  "Use Zsh's advanced parameter expansion safely"
  :severity medium
  :rationale "Zsh has 50+ expansion modifiers, some risky"
  
  (for-all (parameter-expansion? p)
    (allowed-modifiers? p
      '(:- := :? :+                     ; Default/error
        # %                             ; Prefix/suffix removal
        :h :t :r :e                     ; Path modifiers
        :u :l)))                       ; Case conversion

;; Risky expansions to avoid:
;; ${var:s/old/new}    → In-place substitution (can be complex)
;; ${var:offset:len}   → Substring (indexing confusion)
;; ${var:t}            → Basename (safe, actually)
;; ${var:A}            → Absolute path (safe but heavy)

;; ───────────────────────────────────────────────────────────────
;; ZSH FUNCTION DEFINITIONS (Nested functions allowed)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-function-scope
  "Zsh functions have dynamic scope by default"
  :severity medium
  :rationale "Use 'local' to prevent variable leakage"
  
  (for-all (function? f)
    (implies (contains-variables? f)
      (uses-local? f))))

;; Pattern:
;; my_function() {
;;     local var1 var2
;;     local -a array_var     # local array
;;     local -A hash_var      # local associative array
;;     
;;     # function body
;; }

;; ───────────────────────────────────────────────────────────────
;; ZSH ASSOCIATIVE ARRAYS (Unique to Zsh)
;; ───────────────────────────────────────────────────────────────

(constraint zsh-hash-safety
  "Associative arrays require typeset -A"
  :severity medium
  :rationale "Uninitialized associative arrays behave strangely"
  
  (for-all (associative-array? hash)
    (precedes? hash (typeset -A))))

;; Pattern:
;; typeset -A config
;; config[key1]="value1"
;; config[key2]="value2"
;; 
;; echo "${config[key1]}"  # value1

;; ───────────────────────────────────────────────────────────────
;; ZSH PROMPT COMMAND SUBSTITUTION (Dangerous!)
;; ───────────────────────────────────────────────────────────────

(constraint no-prompt-substitution-in-scripts
  "Don't use %-style prompt expansion in scripts"
  :severity critical
  :rationale "Prompt expansions are for interactive shells only"
  
  (not (contains? solution "%")))   ; %d, %m, %n are interactive-only

;; Interactive-only expansions:
;; %d → current directory
;; %m → hostname
;; %n → username
;; %T → time
;;
;; These break in non-interactive scripts.

;; ═══════════════════════════════════════════════════════════════
;; ZSH VS BASH COMPARISON
;; ═══════════════════════════════════════════════════════════════

;; Feature                    Bash    Zsh     Safety Impact
;; ─────────────────────────────────────────────────────────────
;; Array indexing start       0       1       ⚠️ Critical difference
;; Word splitting by default   ✅      ❌      Zsh safer by default
;; Glob expansion safety       low     moderate Zsh more features
;; Function scope              static  dynamic ⚠️ Local required
;; Associative arrays          declare -A typeset -A Syntax difference
;; Strict mode options         -euo    -euo + setopt More options in Zsh
;; Prompt expansions           ❌      ✅      Don't use in scripts

;; ═══════════════════════════════════════════════════════════════
;; CONSTRAINT SUMMARY FOR ZSH
;; ═══════════════════════════════════════════════════════════════

;; Loading zsh/safety enforces:
;; 
;; ✅ Zsh strict mode (setopt NO_UNSET ERR_EXIT PIPE_FAIL)
;; ✅ Array index from 1 (documented, handled)
;; ✅ Quoting for unsafe expansions
;; ✅ Safer glob patterns (no ** or negation)
;; ✅ Local variables in functions
;; ✅ No prompt expansions in scripts
;; ✅ Associative arrays properly typed
;; ✅ Conditional syntax [[ ]] not [ ]
;;
;; These constraints prevent the most common Zsh-specific bugs.
