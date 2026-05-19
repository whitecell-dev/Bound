;; ═══════════════════════════════════════════════════════════════
;; ZIG SAFETY CONSTRAINTS
;; Core safety properties for Zig code generation
;; ═══════════════════════════════════════════════════════════════

(constraint-module zig/safety
  "Core safety constraints for Zig code generation"
  :version "0.1.0"
  :author "Token Golf Team"
  :target-version "0.11+")

;; ───────────────────────────────────────────────────────────────
;; ALLOCATOR DISCIPLINE (The #1 Zig Correctness Issue)
;; ───────────────────────────────────────────────────────────────

(constraint balanced-allocation
  "Every alloc must have corresponding free or defer"
  :severity critical
  :rationale "Memory leaks are silent failures in production"
  
  (for-all (allocation? a)
    (exists (deallocation? d)
      (and
        (same-allocator? a d)
        (control-flow-paired? a d)
        (or
          (defer-statement? d)
          (errdefer-statement? d)
          (manual-free? d))))))

;; Pattern (Arena - automatically freed):
;; var arena = std.heap.ArenaAllocator.init(allocator);
;; defer arena.deinit();
;; const arena_allocator = arena.allocator();

;; Pattern (Manual - must be freed):
;; const data = try allocator.alloc(u8, size);
;; defer allocator.free(data);

;; Anti-patterns this prevents:
;; ❌ const data = try allocator.alloc(u8, 100);
;;    return data;  // LEAK! No defer, data escapes scope
;;
;; ❌ if (condition) {
;;        const temp = try allocator.alloc(u8, 10);
;;        return error.Failed;  // LEAK! Early return
;;    }
;;
;; ✅ const data = try allocator.alloc(u8, 100);
;;    defer allocator.free(data);
;;    return data;  // OK, freed before return

(constraint allocator-lifetime-discipline
  "Use appropriate allocator for data lifetime"
  :severity critical
  :rationale "Wrong allocator = memory leak or use-after-free"
  
  (rules
    (request-scoped-data? → arena-allocator)
    (function-local-temp? → arena-allocator)
    (short-lived-collection? → arena-allocator)
    (long-lived-data? → gpa-allocator)
    (global-state? → gpa-allocator)
    (fixed-known-size? → fixed-buffer-allocator)
    (stack-possible? → stack-fallback-allocator)))

;; Allocator decision tree:
;; 
;; "Is this data request-scoped (HTTP handler, single function)?"
;;   YES → Arena (batch free at end)
;;   NO → Continue
;;
;; "Do I know the exact size at comptime?"
;;   YES → Fixed buffer allocator
;;   NO → Continue
;;
;; "Does this data outlive the function?"
;;   YES → GPA (general purpose allocator)
;;   NO → Arena or stack

;; Example (Request handler):
;; pub fn handleRequest(gpa: Allocator, body: []const u8) ![]const u8 {
;;     var arena = std.heap.ArenaAllocator.init(gpa);
;;     defer arena.deinit();  // Frees ALL allocations at once
;;     
;;     const arena_alloc = arena.allocator();
;;     
;;     // All temp allocations use arena
;;     const parsed = try json.parseFromSlice(Request, arena_alloc, body, .{});
;;     const validated = try validate(arena_alloc, parsed.value);
;;     
;;     // Final result uses GPA (outlives function)
;;     return try json.stringifyAlloc(gpa, validated, .{});
;; }

;; ───────────────────────────────────────────────────────────────
;; ERROR HANDLING (Zig's Killer Feature - Use It!)
;; ───────────────────────────────────────────────────────────────

(constraint error-propagation
  "Errors must be handled or propagated, never swallowed"
  :severity critical
  :rationale "Silent error swallowing = production bugs"
  
  (for-all (error-union? e)
    (or
      (pattern-matches? e '(try EXPR))           ; Propagate
      (pattern-matches? e '(EXPR catch |err| ...)) ; Handle
      (pattern-matches? e '(EXPR catch ...))     ; Handle (ignore value)
      )))

;; Anti-patterns this prevents:
;; ❌ const result = someFunction() catch undefined;  // SWALLOWS ERROR!
;; ❌ const result = someFunction() catch {};         // SWALLOWS ERROR!
;; ❌ _ = someFunction();                            // IGNORES ERROR!
;;
;; ✅ const result = try someFunction();             // Propagates
;; ✅ const result = someFunction() catch |err| {    // Handles
;;        log.err("Failed: {}", .{err});
;;        return err;
;;    };

(constraint no-error-swallowing
  "Empty catch blocks or undefined are forbidden"
  :severity critical
  :rationale "Worse than unchecked exceptions in other languages"
  
  (for-all (catch-block? c)
    (and
      (not (empty-body? c))
      (not (returns? c 'undefined))
      (or
        (logs-error? c)
        (transforms-error? c)
        (returns-error? c)
        (has-documented-reason? c)))))  ; "catch unreachable" with comment

;; Only acceptable empty catch:
;; const result = func() catch unreachable;  // Only if provably can't fail
;; // Document WHY it can't fail

(constraint error-context-preservation
  "Error handling must preserve context"
  :severity high
  :rationale "Debugging production issues requires context"
  
  (for-all (error-transformation? t)
    (implies (catches-and-returns-different-error? t)
      (or
        (wraps-original-error? t)
        (logs-original-error? t)
        (includes-context? t)))))

;; Pattern:
;; const data = readFile(path) catch |err| {
;;     log.err("Failed to read config file '{s}': {}", .{path, err});
;;     return error.ConfigReadFailed;
;; };

;; ───────────────────────────────────────────────────────────────
;; INITIALIZATION (Undefined Behavior Prevention)
;; ───────────────────────────────────────────────────────────────

(constraint init-before-use
  "Variables must be initialized before read"
  :severity critical
  :rationale "Reading uninitialized memory is undefined behavior"
  
  (for-all (var? v)
    (implies (read-access? v)
      (or
        (initialized-at-declaration? v)
        (definitely-assigned-before-read? v)
        (explicitly-undefined? v)))))  ; var x: u32 = undefined; (intentional)

;; Anti-patterns:
;; ❌ var x: u32;
;;    if (condition) x = 5;
;;    return x;  // Might be uninitialized!
;;
;; ❌ var buffer: [100]u8;
;;    return buffer[0];  // Uninitialized read!
;;
;; ✅ var x: u32 = 0;
;;    if (condition) x = 5;
;;    return x;  // Always initialized
;;
;; ✅ var buffer: [100]u8 = undefined;  // Explicit (intentional perf)
;;    @memset(&buffer, 0);  // Then initialize
;;    return buffer[0];

(constraint no-undefined-escape
  "Undefined values cannot escape their scope"
  :severity critical
  :rationale "Returning undefined memory is UB"
  
  (for-all (return-statement? r)
    (not (contains-undefined? (return-value r)))))

;; Pattern:
;; ❌ fn getBuffer() [100]u8 {
;;        var buf: [100]u8 = undefined;
;;        return buf;  // UNDEFINED BEHAVIOR!
;;    }
;;
;; ✅ fn getBuffer() [100]u8 {
;;        var buf: [100]u8 = undefined;
;;        @memset(&buf, 0);
;;        return buf;  // OK, initialized
;;    }

;; ───────────────────────────────────────────────────────────────
;; POINTER SAFETY (Zig Has Raw Pointers - Be Careful!)
;; ───────────────────────────────────────────────────────────────

(constraint no-stack-escape
  "Stack-allocated data cannot escape via pointer"
  :severity critical
  :rationale "Pointer to stack memory = use-after-free"
  
  (for-all (pointer-to-local? p)
    (not (escapes-function? p))))

;; Anti-patterns:
;; ❌ fn getBadPointer() *const u32 {
;;        const x: u32 = 42;
;;        return &x;  // DANGLING POINTER!
;;    }
;;
;; ❌ fn fillSlice(allocator: Allocator) ![]u32 {
;;        var buffer: [10]u32 = undefined;
;;        return &buffer;  // STACK ESCAPE!
;;    }
;;
;; ✅ fn getGoodPointer(allocator: Allocator) !*u32 {
;;        const x = try allocator.create(u32);
;;        x.* = 42;
;;        return x;  // Heap allocation, OK
;;    }

(constraint null-pointer-checking
  "Optional pointers must be checked before dereference"
  :severity critical
  :rationale "Null dereference = segfault"
  
  (for-all (optional-pointer? p)
    (implies (dereference? p)
      (or
        (null-checked? p)
        (unwrapped-with-if? p)
        (unwrapped-with-orelse? p)))))

;; Pattern:
;; const maybe_ptr: ?*Data = getOptional();
;; 
;; // Option 1: if unwrap
;; if (maybe_ptr) |ptr| {
;;     ptr.field = value;  // Safe
;; }
;;
;; // Option 2: orelse
;; const ptr = maybe_ptr orelse return error.NotFound;
;; ptr.field = value;  // Safe

(constraint pointer-alignment
  "Pointer casts must respect alignment"
  :severity high
  :rationale "Misaligned access = UB or SIGBUS"
  
  (for-all (pointer-cast? c)
    (or
      (alignment-checked? c)
      (uses-aligned-cast? c)
      (compile-time-verified? c))))

;; Pattern:
;; ❌ const ptr = @ptrCast(*u64, byte_ptr);  // Might be misaligned!
;;
;; ✅ const ptr = @ptrCast(*align(1) u64, byte_ptr);  // Explicit
;; ✅ const ptr = std.mem.bytesAsValue(u64, bytes);   // Safe helper

;; ───────────────────────────────────────────────────────────────
;; SLICES AND BOUNDS CHECKING
;; ───────────────────────────────────────────────────────────────

(constraint bounds-checking
  "Array/slice access must be bounds-checked or proven safe"
  :severity critical
  :rationale "Out-of-bounds = crash or memory corruption"
  
  (for-all (slice-access? a)
    (or
      (compile-time-bounds-check? a)
      (runtime-bounds-check? a)
      (iterator-based? a)
      (proven-safe-by-loop-invariant? a))))

;; Patterns:
;; ❌ return arr[index];  // Unsafe! index might be out of bounds
;;
;; ✅ if (index >= arr.len) return error.OutOfBounds;
;;    return arr[index];
;;
;; ✅ for (arr) |item| {  // Iterator is always safe
;;        process(item);
;;    }
;;
;; ✅ return arr[0];  // Compile-time constant, safe if arr.len > 0

(constraint slice-lifetime
  "Slices must not outlive their backing storage"
  :severity critical
  :rationale "Dangling slice = use-after-free"
  
  (for-all (slice? s)
    (lifetime-contained? s (backing-storage s))))

;; Anti-pattern:
;; ❌ fn getSlice() []const u8 {
;;        var buffer: [10]u8 = undefined;
;;        return buffer[0..5];  // DANGLING SLICE!
;;    }
;;
;; ✅ fn getSlice(allocator: Allocator) ![]u8 {
;;        const buffer = try allocator.alloc(u8, 10);
;;        return buffer;  // Heap allocation, OK
;;    }

;; ───────────────────────────────────────────────────────────────
;; INTEGER SAFETY (Overflow is Defined but Dangerous)
;; ───────────────────────────────────────────────────────────────

(constraint overflow-checking
  "Arithmetic operations must handle overflow explicitly"
  :severity high
  :rationale "Silent wraparound causes logic bugs"
  
  (for-all (arithmetic-op? op)
    (or
      (uses-checked-op? op)        ; @addWithOverflow
      (uses-saturating-op? op)     ; std.math.add with saturation
      (compile-time-proven-safe? op)
      (explicitly-wrapping? op)))) ; +% for intentional wrap

;; Pattern:
;; ❌ const result = a + b;  // Silent wraparound on overflow
;;
;; ✅ const result = try std.math.add(u32, a, b);  // Returns error on overflow
;; ✅ const result = a +| b;  // Saturating add
;; ✅ const result = a +% b;  // Explicit wrap (rare, needs comment)

(constraint division-by-zero
  "Division must check for zero divisor"
  :severity critical
  :rationale "Division by zero = crash or UB"
  
  (for-all (division-op? op)
    (or
      (divisor-checked? op)
      (compile-time-nonzero? op)
      (uses-safe-division? op))))

;; Pattern:
;; ❌ const result = numerator / denominator;
;;
;; ✅ if (denominator == 0) return error.DivisionByZero;
;;    const result = numerator / denominator;
;;
;; ✅ const result = std.math.divTrunc(u32, numerator, denominator) catch |err| {
;;        return err;
;;    };

;; ───────────────────────────────────────────────────────────────
;; COMPTIME USAGE (Zig's Superpower - Use It Wisely)
;; ───────────────────────────────────────────────────────────────

(constraint comptime-constants
  "Constants known at compile-time should be comptime"
  :severity medium
  :rationale "Moves errors to compile-time, enables optimizations"
  
  (for-all (const? c)
    (implies (comptime-evaluable? c)
      (comptime-keyword? c))))

;; Pattern:
;; ❌ const buffer_size = 1024;
;;    var buffer: [buffer_size]u8 = undefined;  // Works but not optimal
;;
;; ✅ comptime buffer_size = 1024;
;;    var buffer: [buffer_size]u8 = undefined;  // Guaranteed comptime

(constraint no-comptime-side-effects
  "Comptime code should not have runtime side-effects"
  :severity high
  :rationale "Makes build non-deterministic"
  
  (for-all (comptime-block? b)
    (and
      (not (contains? b file-io))
      (not (contains? b network-io))
      (not (contains? b random-generation))
      (not (contains? b timestamp-generation)))))

;; ───────────────────────────────────────────────────────────────
;; STRUCT AND MEMORY LAYOUT
;; ───────────────────────────────────────────────────────────────

(constraint packed-struct-alignment
  "Packed structs require careful handling"
  :severity high
  :rationale "Packed structs have no alignment guarantees"
  
  (for-all (packed-struct? s)
    (implies (pointer-to-field? s)
      (or
        (unaligned-pointer? (pointer-type))
        (alignment-checked? (pointer-use))))))

;; Pattern:
;; const Packed = packed struct {
;;     a: u8,
;;     b: u16,
;;     c: u8,
;; };
;;
;; ❌ const ptr = &instance.b;  // Might be misaligned!
;;
;; ✅ const ptr: *align(1) u16 = &instance.b;  // Explicit unaligned

(constraint extern-struct-layout
  "Extern structs must match C layout"
  :severity critical
  :rationale "ABI compatibility with C code"
  
  (for-all (extern-struct? s)
    (and
      (no-zig-only-types? s)
      (explicit-ordering? s)
      (documented-c-equivalent? s))))

;; Pattern:
;; const CStruct = extern struct {
;;     field1: c_int,      // Not i32! Use c_int
;;     field2: c_uint,
;;     field3: [*c]const u8,  // C pointer
;; };

;; ───────────────────────────────────────────────────────────────
;; TESTING AND SAFETY MODES
;; ───────────────────────────────────────────────────────────────

(constraint test-coverage
  "Public functions should have tests"
  :severity medium
  :rationale "Untested code is legacy code"
  
  (for-all (public-function? f)
    (exists (test-block? t)
      (tests? t f))))

;; Pattern:
;; pub fn add(a: u32, b: u32) u32 {
;;     return a + b;
;; }
;;
;; test "add basic cases" {
;;     try std.testing.expectEqual(@as(u32, 5), add(2, 3));
;;     try std.testing.expectEqual(@as(u32, 0), add(0, 0));
;; }

(constraint safety-mode-aware
  "Code must work in both Debug and ReleaseSafe"
  :severity high
  :rationale "Different runtime checks in different modes"
  
  (for-all (function? f)
    (and
      (no-debug-only-logic? f)
      (no-release-only-assumptions? f))))

;; Debug vs ReleaseSafe vs ReleaseFast:
;; - Debug: All safety checks enabled
;; - ReleaseSafe: Safety checks enabled, optimizations on
;; - ReleaseFast: Safety checks disabled (UB on violation!)
;;
;; Code should work correctly in Debug and ReleaseSafe.
;; Only use ReleaseFast when profiling proves it necessary.

;; ───────────────────────────────────────────────────────────────
;; UNDEFINED BEHAVIOR CATEGORIES (Never Trigger These!)
;; ───────────────────────────────────────────────────────────────

(constraint undefined-behavior-free
  "Code must not invoke undefined behavior"
  :severity critical
  :rationale "UB = nasal demons, security vulnerabilities"
  
  (forbidden
    (integer-overflow-unchecked)      ; Use checked ops
    (null-pointer-dereference)        ; Check optionals
    (use-after-free)                  ; Allocator discipline
    (double-free)                     ; Defer pairing
    (data-race)                       ; Mutex protection
    (uninitialized-read)              ; Init before use
    (out-of-bounds-access)            ; Bounds checking
    (misaligned-pointer-dereference)  ; Alignment attrs
    (stack-pointer-escape)            ; No return &local
    (slice-of-freed-memory)           ; Lifetime tracking
    (integer-division-by-zero)        ; Zero checking
    (shift-by-type-width)             ; Shift validation
    (invalid-enum-value)              ; Enum validation
    (dangling-pointer-dereference)))  ; Pointer lifetime

;; ───────────────────────────────────────────────────────────────
;; COMMON ANTI-PATTERNS TO PREVENT
;; ───────────────────────────────────────────────────────────────

;; Anti-pattern 1: Leaky error handling
;; ❌ const data = try allocator.alloc(u8, 100);
;;    if (condition) return error.Failed;  // LEAK!
;;
;; ✅ const data = try allocator.alloc(u8, 100);
;;    errdefer allocator.free(data);  // Freed on error return
;;    if (condition) return error.Failed;

;; Anti-pattern 2: Wrong allocator lifetime
;; ❌ fn process(arena: *ArenaAllocator) !*Result {
;;        const data = try arena.allocator().create(Result);
;;        return data;  // Dangling! Arena freed after function
;;    }
;;
;; ✅ fn process(gpa: Allocator, arena: Allocator) !*Result {
;;        const data = try gpa.create(Result);  // GPA outlives function
;;        return data;
;;    }

;; Anti-pattern 3: Silent error swallowing
;; ❌ const result = parseJson(data) catch undefined;
;;
;; ✅ const result = try parseJson(data);

;; Anti-pattern 4: Uninitialized return
;; ❌ fn getData() [100]u8 {
;;        var buffer: [100]u8 = undefined;
;;        return buffer;  // UB!
;;    }
;;
;; ✅ fn getData() [100]u8 {
;;        return [_]u8{0} ** 100;  // Zero-initialized
;;    }

;; Anti-pattern 5: Unchecked optionals
;; ❌ const value = optional_ptr.?.*;  // Crash if null!
;;
;; ✅ const value = (optional_ptr orelse return error.NotFound).*;

;; ═══════════════════════════════════════════════════════════════
;; CONSTRAINT SUMMARY FOR ZIG
;; ═══════════════════════════════════════════════════════════════

;; Loading zig/safety enforces:
;; 
;; ✅ Balanced allocation (every alloc has defer/errdefer)
;; ✅ Correct allocator lifetime (Arena vs GPA vs Fixed)
;; ✅ Error propagation (try) or handling (catch with logic)
;; ✅ No error swallowing (empty catch forbidden)
;; ✅ Initialization before use
;; ✅ No stack pointer escape
;; ✅ Null pointer checking (optional unwrap)
;; ✅ Bounds checking (slice access validation)
;; ✅ Overflow handling (checked arithmetic)
;; ✅ Division-by-zero prevention
;; ✅ Comptime for constants
;; ✅ No undefined behavior triggers
;; ✅ Test coverage for public functions
;; ✅ Safety-mode awareness
;;
;; These constraints prevent ~90% of memory-safety bugs in Zig.
;; The remaining 10% require domain-specific reasoning.
