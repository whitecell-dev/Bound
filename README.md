# Constraint Language for Bash & Zig

**A formal specification language for safe LLM-generated system code.**

---

## Why

LLMs generate Bash and Zig code that looks correct and fails catastrophically.

**Bash**
- Unquoted expansions → path injection, data loss
- Silent failures → `|| true` masking critical errors
- Ambient spawns → orphaned processes, resource leaks

**Zig**
- Allocator leaks → missing `defer free`
- Error swallowing → `catch {}` ignoring failures
- Stack escapes → returning pointers to invalid memory

Code passes unit tests. Production burns.

This constraint language gives LLMs hard boundaries they cannot violate.

---

## What

A declarative specification format that defines safety invariants for generated code.

```lisp
(constraint quote-all-expansions
  (for-all (var-expansion? v) (quoted? v)))

(constraint balanced-allocation
  (for-all (allocation? a)
    (exists (deallocation? d) (control-flow-paired? a d))))
```

Constraints are:

- **Human-readable** — engineers write them
- **Machine-checkable** — verifiers enforce them
- **LLM-guiding** — models generate to satisfy them

---

## How

**1. Load constraints into prompt**

```
Target: Bash
Constraints: bash/safety.lisp

Write a deployment script.
```

**2. Model generates constrained code**

```bash
#!/usr/bin/env bash
set -euo pipefail
readonly APP_DIR="/opt/myapp"
# ... constraints satisfied
```

**3. Verify output**

```bash
$ verify --constraints bash/safety.lisp deploy.sh
✅ All constraints satisfied
```

---

## Use Cases

| Domain | Constraint Priority |
|--------|---------------------|
| Production infrastructure | Safety, error handling, cleanup |
| CI/CD automation | Exit codes, process tracking |
| System daemons | Memory discipline, no leaks |
| Deployment scripts | Rollback, validation, traps |

---

## Status

Alpha. Core constraint modules for Bash and Zig implemented.

Roadmap:
- Constraint verifier tooling
- Token Golf integration (cost + safety)
- Additional constraint libraries

---

## License

MIT
