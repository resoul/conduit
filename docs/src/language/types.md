# Types & Records

Conduit is a statically typed language with a strong, expressive type system. Every expression has a type known at compile time.

---

## Primitive Types

Conduit features built-in primitive types:

| Type | Description | Examples |
| :--- | :--- | :--- |
| `Int` | 64-bit signed integer | `0`, `42`, `-10` |
| `Float` | 64-bit floating-point number | `3.14`, `-0.5` |
| `Bool` | Boolean truth value | `true`, `false` |
| `String` | UTF-8 encoded text string | `"hello"`, `"Conduit"` |
| `Bytes` | Immutable sequence of raw bytes | `Bytes([0, 255])`, `Bytes("hello")` |
| `Void` | Represents the absence of a meaningful return value | Returned by functions without a return value |

---

### String Methods & Length Semantics

`String` values expose methods for inspection, transformation, and splitting:

| Method | Signature | Behavior |
| :--- | :--- | :--- |
| `.len()` | `() -> Int` | Returns UTF-8 byte length (`O(1)`). |
| `.is_empty()` | `() -> Bool` | Returns `true` when the string has length `0`. |
| `.trim()` | `() -> String` | Strips leading and trailing whitespace. |
| `.lower()` / `.upper()` | `() -> String` | Converts text to lowercase or uppercase. |
| `.contains(sub)` | `(String) -> Bool` | Checks whether `sub` occurs in the string. |
| `.starts_with(prefix)` | `(String) -> Bool` | Checks whether the string begins with `prefix`. |
| `.ends_with(suffix)` | `(String) -> Bool` | Checks whether the string ends with `suffix`. |
| `.split(sep)` | `(String) -> [String]` | Splits on `sep`. |
| `.replace(from, to)` | `(String, String) -> String` | Replaces all occurrences of `from` with `to` (returns the original string unchanged when `from == ""`). |
| `.to_int()` | `() -> Int \| ParseError` | Parses a strict decimal integer without surrounding whitespace. |
| `.to_float()` | `() -> Float \| ParseError` | Parses a finite floating-point number without surrounding whitespace. |
| `.to_string()` | `() -> String` | Identity conversion on `String`. |

> **Note:** `cdt.validation` constraints `min` and `max` measure string character count in Unicode scalar values, while `String.len()` returns raw UTF-8 bytes.

### Explicit `.to_string()` Conversion

Conduit never performs implicit string coercion with `+`. Convert `Int`, `Float`, or `Bool` explicitly via `.to_string()`:

```conduit
count := 42
ratio := 3.5
ok := true
msg := "count=" + count.to_string() + ", ratio=" + ratio.to_string() + ", ok=" + ok.to_string()
```

### `Float` & Strict Numeric Typing

Conduit enforces strict separation between `Int` and `Float` (`f64`): arithmetic (`+`, `-`, `*`, `/`), unary `-`, and comparisons (`<`, `<=`, `>`, `>=`, `==`, `!=`) require matching operand types. Dividing a `Float` by `0.0` raises a `Runtime error: Division by zero` rather than propagating `NaN` or `Infinity`.

- Convert integers explicitly via `n.to_float() -> Float`.
- Round or format floats via `.floor() -> Float`, `.ceil() -> Float`, `.round() -> Float`, and `.to_string() -> String`.
- Both `Int` and `Float` provide `.abs()`, `.min(other)`, `.max(other)`, and `.clamp(lo, hi)`.

### Bitwise operators

`Int` supports `&`, `|`, `^`, `<<`, and `>>`. Shifts take counts from 0 through 63.
Left shift discards bits past the 64-bit boundary. Right shift preserves the sign bit.
Shifts bind below arithmetic and above comparisons. The remaining bitwise operators bind
below comparisons in this order, from highest to lowest precedence: `&`, `^`, `|`.

```conduit
mask := 1 << 5
flags := (3 | mask) ^ 1
enabled := (flags & mask) != 0
```

### Binary data

`Bytes(text)` copies the UTF-8 bytes of a `String`. `Bytes([0, 255])` builds a
sequence from integers in the range 0 through 255. `bytes.len()` returns the byte count,
and `bytes[index]` returns an `Int | IndexError`. `bytes.get(index)` returns an optional byte
and `bytes.slice(start, end)` returns a `Bytes` subsequence. `bytes.to_list()` produces a
`[Int]` representation. `bytes.to_string()` decodes UTF-8 with replacement characters
for invalid sequences.

## Optional Types (`T?`) and `nil`

Any type can be marked as optional by appending a question mark `?`:

```conduit
var maybe_user: String? = nil
```

An optional type represents a value that is either of type `T` or `nil`.

### Null-Coalescing Operator (`??`)

The null-coalescing operator `??` unwraps an optional value, providing a fallback value if the left operand is `nil`:

```conduit
var score: Int? = nil
actual_score := score ?? 0 // Evaluates to 0

score = 42
updated_score := score ?? 0 // Evaluates to 42
```

### Optional Chaining (`?.`)

Access fields on an optional struct (`T?`) safely with `?.`. If the target is `nil`, the expression evaluates to `nil` without evaluating further chained fields:

```conduit
city := user?.address?.city ?? "Unknown"
```

### Flow-Sensitive Narrowing

Comparing an optional binding against `nil` narrows `T?` to `T` inside `guard x != nil else { ... }`, `if x != nil { ... }`, and `while x != nil { ... }`. Assigning `nil` back to a `var x: T?` resets the narrowed type back to `T?`.

### Strict String Number Parsing (`ParseError`)

Parse strings explicitly into numbers using `.to_int() -> Int | ParseError` and `.to_float() -> Float | ParseError`, where `ParseError { value: String, message: String }` is built into the prelude:

```conduit
n := "42".to_int()?
f := "3.14".to_float()?
```

Both methods reject surrounding whitespace unless `.trim()` is called first, and `.to_float()` rejects non-finite values such as `"NaN"` or `"Infinity"`.

> [!IMPORTANT]
> **Difference between `T?` and `T | Error`:**
> - `T?` (an optional) indicates mere presence or absence of a value. It does not carry diagnostic error details and cannot be unwrapped with the `?` try operator.
> - `T | Error` (a union with an error type) indicates a fallible operation. It carries detailed error fields and can be propagated using the `?` try operator.

---

## Custom Struct Types (`struct`)

Custom data structs are defined with the `struct` keyword:

```conduit
struct Point {
    x: Int
    y: Int
}
```

Struct fields can also specify default values (`= expr`), allowing omitted fields in constructors:

```conduit
struct Config {
    host: String = "localhost"
    port: Int = 8080
}

cfg := Config(port: 9090) // host defaults to "localhost"
```

### Instantiation

Records are instantiated using named arguments matching their field names:

```conduit
pt := Point(x: 10, y: 20)
```

### Field Access

Fields are accessed using dot notation:

```conduit
print(pt.x) // 10
print(pt.y) // 20
```

### Record Spread (`Type(..base, field: val)`)

Create an updated copy of a struct by spreading an existing instance with `..base` as the first named argument and overriding specific fields:

```conduit
p1 := Point(x: 10, y: 20)
p2 := Point(..p1, x: 99) // Point(x: 99, y: 20)
```

Rules for record spread:
- `..base` must appear first inside the named-argument constructor list (`Type(..base, field: val)`).
- `base` must have the exact same struct type as `Type` (no positional arguments may be mixed with record spread).
- Every field omitted after `..base` keeps its value from `base`.

### Generic Struct Types (`struct Name<T, ...>`)

Structs can declare non-empty, unique type parameters to parameterize their fields across arbitrary concrete types (including nested generic containers):

```conduit
struct Page<T> {
    items: [T]
    total: Int
}

struct Pair<A, B> {
    first: A
    second: B
}

var page: Page<String> = Page(items: ["a", "b"], total: 2)
```

Different type arguments produce distinct, incompatible types (`Page<Int>` cannot be assigned to `Page<String>`). When pattern-matching generic records in a `switch`, match the base type name (`case Page(p):`) and `p` receives its concrete instantiated field types. Public `export` types and functions cannot leak private types inside generic type arguments.

---

## Runnable Example

```conduit
struct Point {
    x: Int
    y: Int
}

---

## Enums (`enum`)

Enums define nominal scalar types with a fixed set of named variants (`export enum` makes them importable from other modules):

```conduit
enum Role {
    Admin,
    User,
    Guest
}

func label(r: Role) -> String {
    switch r {
        case Role.Admin:
            return "admin"
        case Role.User:
            return "user"
        case _:
            return "guest"
    }
}
```

Unit-only enums (no payload fields) support `==`, `!=`, `switch` matching, lists (`[Role]`), and maps (`Map<Role, String>`) with zero heap allocation.

### Tagged Unions (Data Enums)

Enum variants can also carry named payload fields and default field values, creating tagged union types (`export enum` works identically across modules):

```conduit
enum Event {
    Ping,
    Message(user: String, text: String, room: Int = 1),
    Close(code: Int = 1000)
}

func describe(ev: Event) -> String {
    switch ev {
        case Event.Ping:
            return "ping"
        case Event.Message(user, text):
            return "{user}: {text}"
        case Event.Close(code: c):
            return "closed:{c}"
    }
}
```

- **Construction**: Unit variants use `Event.Ping`; payload variants accept named or positional arguments and apply field defaults: `Event.Message(user: "alice", text: "hi")`.
- **Destructuring in `switch`**: Match with positional bindings (`Event.Message(u, t)`), named bindings (`Event.Message(text: t)`), wildcard discard (`Event.Message(_)`), or exhaustive matching across all variants.
- **JSON & OpenAPI**: `json.encode` / `json.decode` serialize data enums using `"type"` as the discriminator field (e.g. `{"type":"Ping"}` or `{"type":"Message","user":"alice","text":"hi","room":1}`), so variant fields cannot be named `"type"`. `conduit openapi` automatically emits `oneOf` with `discriminator.propertyName = "type"`.

---

## Methods & Interfaces (`impl`, `interface`, `Self`)

User-defined `struct`s, `enum`s, and built-in types can attach associated functions, `self` instance methods, and shared `interface` contracts:

```conduit
interface Printable {
    func format(self) -> String
}

interface Combinable {
    func combine(self, other: Self) -> Self
}

struct Vec2 {
    x: Int
    y: Int
}

impl Vec2 {
    func zero() -> Vec2 {
        return Self(x: 0, y: 0)
    }

    func scaled(self, factor: Int) -> Self {
        return Vec2(x: self.x * factor, y: self.y * factor)
    }
}

impl Printable for Vec2 {
    func format(self) -> String {
        return "({self.x}, {self.y})"
    }
}

impl Combinable for Vec2 {
    func combine(self, other: Self) -> Self {
        return Vec2(x: self.x + other.x, y: self.y + other.y)
    }
}
```

Generic structs support parameterized and conditional implementations:

```conduit
struct Box<T> { val: T }

impl<T> Box<T> {
    func map<U>(self, f: (T) -> U) -> Box<U> {
        return Box(val: f(self.val))
    }
}

impl<T: Printable> Printable for Box<T> {
    func format(self) -> String {
        inner := self.val.format()
        return "Box({inner})"
    }
}
```

Export an `interface` or target type with `export` to use its implementations from importing modules.

---

func main() -> Void {
    var score: Int? = nil
    print(score ?? 100)
    pt := Point(x: 10, y: 20)
    print("{pt.x}:{pt.y}")
}
```

### Running the Example

```bash
conduit run types.cdt
```

Output:

```text
100
10:20
```

