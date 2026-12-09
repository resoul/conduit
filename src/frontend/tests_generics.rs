use std::collections::HashMap;

use crate::frontend::{check_source, compile_source, compile_with_modules};
use crate::vm::Vm;
use crate::vm::value::Obj;

#[test]
fn string_interpolation_fields_escapes_closures_and_errors() {
    let src = r#"
struct Row {
    name: String,
    count: Int,
}

func greet(name: String, row: Row, ok: Bool, ratio: Float) -> String {
    head := "hello {name}!"
    mid := "row={row.name}:{row.count},ok={ok},r={ratio}"
    escaped := "lit:\{name\} \{bad {123} {a+b} {unclosed"
    fn := () => "cap:{head}"
    cap := fn()
    return "{cap}|{mid}|{escaped}"
}

func run_greet() -> String {
    return greet("world", Row("alpha", 7), true, 1.5)
}
"#;
    let module = compile_source(src).expect("interpolation program should compile");
    let mut vm = Vm::new();
    let res = vm
        .call_obj(&module, module.func_id("run_greet").unwrap(), &[], &[])
        .unwrap();
    let Obj::Str(s) = res else {
        panic!("expected string, got {:?}", res);
    };
    assert_eq!(
        s.as_ref(),
        "cap:hello world!|row=alpha:7,ok=true,r=1.5|lit:{name} {bad {123} {a+b} {unclosed"
    );

    assert!(check_source("func f() -> String { return \"hi {missing}\" }").is_err());
    assert!(
        check_source("struct R { a: Int }\nfunc f(r: R) -> String { return \"{r.nope}\" }").is_err()
    );
}

#[test]
fn generics_structs_funcs_inference_nested_spread_fold_and_errors() {
    let src = r#"
struct Box<T> {
    value: T,
}

struct Pair<A, B> {
    first: A,
    second: B,
}

func id<T>(x: T) -> T {
    return x
}

func make_pair<A, B>(a: A, b: B) -> Pair<A, B> {
    return Pair(a, b)
}

func fold<T, Acc>(items: [T], init: Acc, f: (Acc, T) -> Acc) -> Acc {
    var acc = init
    for item in items {
        acc = f(acc, item)
    }
    return acc
}

func test_all() -> String {
    b1 := Box<Int>(10)
    b2 := Box(..b1, value: 43)
    b_str := Box("ok")
    p := make_pair(id<Int>(b2.value), id(b_str.value))
    nested := Box([Pair("k1", 2), Pair("k2", 5)])
    sum := fold(nested.value, 0, (acc: Int, item: Pair<String, Int>) => acc + item.second)
    return "{p.first}:{p.second}:{sum}"
}
"#;
    let module = compile_source(src).expect("generics program should compile");
    let mut vm = Vm::new();
    let res = vm
        .call_obj(&module, module.func_id("test_all").unwrap(), &[], &[])
        .unwrap();
    match res {
        Obj::Str(s) => assert_eq!(s.as_ref(), "43:ok:7"),
        other => panic!("expected Str, got {:?}", other),
    }

    // Wrong generic arity
    assert!(
        check_source("struct Box<T> { v: T }\nfunc f() -> Box<Int, String> { return Box(1) }")
            .is_err()
    );
    // Conflicting inferred T
    assert!(
        check_source(
            "func same<T>(a: T, b: T) -> T { return a }\nfunc f() -> Int { return same(1, \"x\") }"
        )
        .is_err()
    );
    // Cannot infer unmentioned T
    assert!(
        check_source("func empty<T>() -> [T] { return [] }\nfunc f() -> [Int] { return empty() }")
            .is_err()
    );
    // First-class reference to uninstantiated generic func
    assert!(
        check_source("func id<T>(x: T) -> T { return x }\nfunc f() -> Int {\n g := id\n return 0\n}")
            .is_err()
    );
}

#[test]
fn generics_validation_json_and_switch_patterns() {
    let src = r#"
import "cdt.json" as json
import "cdt.validation" as val

struct User {
    name: String @v_ok @val.min(2),
}

[#validator]
func v_ok(s: String) -> Void | val.Issue {
    if s == "bad" { return val.Issue("bad", "reserved name") }
}

struct Page<T> {
    items: [T],
    total: Int @val.min(1),
}

func make_page_or_err(ok: Bool) -> Page<User> | val.ValidationError {
    if ok {
        return val.check(Page<User>([User("Ada")], 1))
    }
    return val.check(Page([User("bad")], 0))
}

func test_inferred_switch_inner(ok: Bool) -> String | IndexError {
    switch make_page_or_err(ok) {
        case Page(p):
            u := p.items[0]?
            return "inferred:{u.name}:{p.total}"
        case val.ValidationError(e):
            n := e.issues.len()
            return "err:{n}"
    }
    return ""
}

func test_explicit_and_inferred_switch(ok: Bool) -> String {
    switch test_inferred_switch_inner(ok) {
        case IndexError(e): return e.message
        case String(s): return s
    }
    return ""
}

func test_explicit_case_and_json_inner() -> String | json.EncodeError | json.DecodeError | IndexError {
    res := make_page_or_err(true)
    var label = ""
    switch res {
        case Page<User>(p): label = json.encode(p)?
        case val.ValidationError(_): label = "err"
    }
    decoded := json.decode<Page<User>>(label)?
    u := decoded.items[0]?
    return u.name
}

func test_explicit_case_and_json() -> String {
    switch test_explicit_case_and_json_inner() {
        case json.EncodeError(e): return "enc:{e.message}"
        case json.DecodeError(e): return "dec:{e.message}"
        case IndexError(e): return "idx:{e.message}"
        case String(s): return s
    }
    return ""
}
"#;
    let module = compile_source(src).expect("generic json + validation + switch should compile");
    let mut vm = Vm::new();

    let s1 = vm
        .call_obj(
            &module,
            module.func_id("test_explicit_and_inferred_switch").unwrap(),
            &[1],
            &[],
        )
        .unwrap();
    assert_eq!(
        match s1 {
            Obj::Str(s) => s.to_string(),
            o => panic!("{:?}", o),
        },
        "inferred:Ada:1"
    );

    let s2 = vm
        .call_obj(
            &module,
            module.func_id("test_explicit_and_inferred_switch").unwrap(),
            &[0],
            &[],
        )
        .unwrap();
    assert_eq!(
        match s2 {
            Obj::Str(s) => s.to_string(),
            o => panic!("{:?}", o),
        },
        "err:2"
    );

    let s3 = vm
        .call_obj(
            &module,
            module.func_id("test_explicit_case_and_json").unwrap(),
            &[],
            &[],
        )
        .unwrap();
    assert_eq!(
        match s3 {
            Obj::Str(s) => s.to_string(),
            o => panic!("{:?}", o),
        },
        "Ada"
    );

    // Ambiguous bare `case Page(p):` when two distinct instantiations exist in union
    let ambig = r#"
struct Page<T> { x: T }
func g(b: Bool) -> Page<Int> | Page<String> {
    if b { return Page(1) }
    return Page("a")
}
func f(b: Bool) -> Int {
    switch g(b) {
        case Page(p): return 1
    }
    return 0
}
"#;
    assert!(check_source(ambig).is_err());
}

#[test]
fn list_index_try_methods_float_and_tuple_destructuring() {
    let src = r#"
func try_index(xs: [Int], i: Int) -> Int | IndexError {
    v := xs[i]?
    return v * 10
}

func catch_index(xs: [Int], i: Int) -> String {
    switch xs[i] {
        case IndexError(e): return e.message
        case Int(v): return v.to_string()
    }
    return ""
}

func test_list_methods_inner() -> String | IndexError {
    xs := [10, 20, 30, 40]
    g0 := xs.get(1) ?? -1
    g_oob := xs.get(99) ?? -1
    g_neg := xs.get(-1) ?? -1

    var opts: [Int?] = [1, nil]
    o_hit := opts.get(0) ?? -1
    o_nil := opts.get(1) ?? -1
    o_oob := opts.get(5) ?? -1

    has20 := xs.contains(20)
    has99 := xs.contains(99)
    sl := xs.slice(1, 3)
    rev := sl.reverse()

    words := ["  hi ", "THERE"]
    w0 := words[0]?
    w1 := words[1]?
    trimmed := w0.trim()
    low := w1.lower()
    up := trimmed.upper()
    joined := [up, low].join("-")

    var enum_acc = ""
    for (i, w) in rev.enumerate() {
        enum_acc = "{enum_acc}{i}={w};"
    }

    (a, b) := (123, "pair")
    var sw = ""
    switch (4, 5) {
        case (x, y):
            sum_xy := x + y
            sw = "{sum_xy}"
    }

    return "{g0},{g_oob},{g_neg}|{o_hit},{o_nil},{o_oob}|{has20},{has99}|{joined}|{enum_acc}|{a}:{b}:{sw}"
}

func test_list_methods() -> String {
    switch test_list_methods_inner() {
        case IndexError(e): return e.message
        case String(s): return s
    }
    return ""
}

func test_float_lists_inner() -> String | IndexError {
    fs := [1.5, 2.5]
    fs.append(3.5)
    has := fs.contains(2.5)
    var sum = 0.0
    for f in fs {
        sum = sum + f
    }
    big := fs |> filter(x => x > 2.0) |> map(x => x * 2.0)
    blen := big.len()
    b0 := big[0]?
    b1 := big[1]?
    return "{sum}:{has}:{blen}:{b0}:{b1}"
}

func test_float_lists() -> String {
    switch test_float_lists_inner() {
        case IndexError(e): return e.message
        case String(s): return s
    }
    return ""
}

func run_oob() -> String { return catch_index([5, 6], 5) }
func run_neg() -> String { return catch_index([5, 6], -1) }
func run_ok() -> String { return catch_index([5, 6], 1) }
func run_try() -> Int {
    switch try_index([3, 4], 9) {
        case IndexError(_): return -77
        case Int(n): return n
    }
    return 0
}
"#;
    let module = compile_source(src).expect("list/tuple/float program should compile");
    let mut vm = Vm::new();

    let s = vm
        .call_obj(&module, module.func_id("test_list_methods").unwrap(), &[], &[])
        .unwrap();
    assert_eq!(
        match s {
            Obj::Str(s) => s.to_string(),
            o => panic!("{:?}", o),
        },
        "20,-1,-1|1,-1,-1|true,false|HI-there|0=30;1=20;|123:pair:9"
    );

    let fs = vm
        .call_obj(&module, module.func_id("test_float_lists").unwrap(), &[], &[])
        .unwrap();
    assert_eq!(
        match fs {
            Obj::Str(s) => s.to_string(),
            o => panic!("{:?}", o),
        },
        "7.5:true:2:5:7"
    );

    let oob = vm.call_obj(&module, module.func_id("run_oob").unwrap(), &[], &[]).unwrap();
    let neg = vm.call_obj(&module, module.func_id("run_neg").unwrap(), &[], &[]).unwrap();
    let ok = vm.call_obj(&module, module.func_id("run_ok").unwrap(), &[], &[]).unwrap();
    let tr = vm.call_scalar(&module, module.func_id("run_try").unwrap(), &[], &[]).unwrap();
    assert!(matches!(oob, Obj::Str(ref st) if st.contains("out of bounds")));
    assert!(matches!(neg, Obj::Str(ref st) if st.contains("out of bounds")));
    assert!(matches!(ok, Obj::Str(ref st) if st.as_ref() == "6"));
    assert_eq!(tr, (-77i64) as u64);

    // Reject index assignment arr[0] = v
    let err_idx = check_source("func f() -> Int {\n xs := [1, 2]\n xs[0] = 3\n return 0\n}")
        .expect_err("index assign should fail");
    assert!(err_idx.contains("assign") || err_idx.contains("Index") || err_idx.contains("Cannot"), "got: {}", err_idx);
    // Reject .join on non-string list
    assert!(check_source("func f() -> String { return [1, 2].join(\",\") }").is_err());
}

#[test]
fn generic_exports_across_modules() {
    let mut modules = HashMap::new();
    modules.insert(
        "./box",
        "export struct Wrap<T> { val: T }\nexport func unwrap_or<T>(x: Wrap<T>, f: (T) -> Int) -> Int { return f(x.val) }",
    );
    let main = "import { Wrap, unwrap_or } from \"./box\"\nexport func main() -> Int {\n w := Wrap(21)\n return unwrap_or(w, (v: Int) => v * 2)\n}";
    let m = compile_with_modules(main, &modules).expect("cross-module generics should compile");
    let mut vm = Vm::new();
    let out = vm.call_scalar(&m, m.func_id("main").unwrap(), &[], &[]).unwrap();
    assert_eq!(out, 42);
}

#[test]
fn print_prelude_errors_ceil_and_string_parse() {
    let src = r#"
export func test_print_and_ceil() -> String {
    print(42)
    print(3.5)
    print(true)
    print("hello")
    print([1, 2, 3])
    c1 := (3.1).ceil()
    c2 := (-2.9).ceil()
    c3 := (4.0).ceil()
    return "{c1}:{c2}:{c3}"
}

func use_ctors(flag: Int) -> String | IndexError | KeyError | ParseError {
    if flag == 0 {
        e1 := IndexError(5, 3, "pos idx")
        return e1
    }
    if flag == 1 {
        return KeyError(message: "named key", key: "k1")
    }
    if flag == 2 {
        return ParseError("xyz", "bad parse")
    }
    return "ok"
}

export func inspect_ctor(flag: Int) -> String {
    switch use_ctors(flag) {
        case String(s): return s
        case IndexError(e): return "idx:{e.index}:{e.length}:{e.message}"
        case KeyError(e): return "key:{e.key}:{e.message}"
        case ParseError(e): return "parse:{e.value}:{e.message}"
    }
    return ""
}

func parse_both(si: String, sf: String) -> Float | ParseError {
    n := si.to_int()?
    f := sf.to_float()?
    return n.to_float() + f
}

export func test_parse(si: String, sf: String) -> String {
    switch parse_both(si, sf) {
        case Float(v): return "{v}"
        case ParseError(e): return "err:{e.value}:{e.message}"
    }
    return ""
}
"#;
    let m = compile_source(src).expect("should compile");
    let mut vm = Vm::new();

    let s = vm.call_obj(&m, m.func_id("test_print_and_ceil").unwrap(), &[], &[]).unwrap();
    assert!(matches!(s, Obj::Str(ref st) if st.as_ref() == "4:-2:4"), "got {:?}", s);

    let r0 = vm.call_obj(&m, m.func_id("inspect_ctor").unwrap(), &[0], &[]).unwrap();
    let r1 = vm.call_obj(&m, m.func_id("inspect_ctor").unwrap(), &[1], &[]).unwrap();
    let r2 = vm.call_obj(&m, m.func_id("inspect_ctor").unwrap(), &[2], &[]).unwrap();
    assert!(matches!(r0, Obj::Str(ref st) if st.as_ref() == "idx:5:3:pos idx"));
    assert!(matches!(r1, Obj::Str(ref st) if st.as_ref() == "key:k1:named key"));
    assert!(matches!(r2, Obj::Str(ref st) if st.as_ref() == "parse:xyz:bad parse"));

    let p_ok = vm
        .call_obj(&m, m.func_id("test_parse").unwrap(), &[], &[Obj::str("10"), Obj::str("2.5")])
        .unwrap();
    let p_bad_int = vm
        .call_obj(&m, m.func_id("test_parse").unwrap(), &[], &[Obj::str("abc"), Obj::str("1.0")])
        .unwrap();
    let p_bad_float = vm
        .call_obj(&m, m.func_id("test_parse").unwrap(), &[], &[Obj::str("10"), Obj::str("NaN")])
        .unwrap();
    assert!(matches!(p_ok, Obj::Str(ref st) if st.as_ref() == "12.5"));
    assert!(matches!(p_bad_int, Obj::Str(ref st) if st.starts_with("err:abc:")));
    assert!(matches!(p_bad_float, Obj::Str(ref st) if st.starts_with("err:NaN:")));

    // Reject printing Void
    assert!(check_source("func f() -> Void {} func g() -> Void { print(f()) }").is_err());
}

#[test]
fn map_full_methods_indexing_iteration_and_cow() {
    let src = r#"
func lookup_or_err(m: Map<String, Int>, k: String) -> Int | KeyError {
    v := m[k]?
    return v * 2
}

export func test_string_int_map() -> String {
    m := Map.from([("b", 2), ("a", 1), ("c", 3)])
    m.set("d", 4)
    has_a := m.contains_key("a")
    has_z := m.contains_key("z")
    copy := m
    removed := copy.remove("a") ?? -1
    copy_has_a := copy.contains_key("a")
    orig_has_a := m.contains_key("a")
    ks := m.keys().join(",")

    var sum = 0
    for v in m.values() {
        sum = sum + v
    }

    var order = ""
    for (k, v) in m {
        order = "{order}{k}={v};"
    }

    var entries_acc = 0
    for pair in m.entries() {
        (ek, ev) := pair
        entries_acc = entries_acc + ek.len() + ev
    }

    g1 := match_lookup(m, "c")
    g2 := match_lookup(m, "missing")
    return "{has_a}:{has_z}:{removed}:{copy_has_a}:{orig_has_a}:{ks}:{sum}:{order}:{entries_acc}:{g1}:{g2}"
}

func match_lookup(m: Map<String, Int>, k: String) -> String {
    switch lookup_or_err(m, k) {
        case Int(n): return "{n}"
        case KeyError(e): return "err:{e.key}"
    }
    return ""
}

func idx_int_str(m: Map<Int, String>, k: Int) -> String | KeyError {
    v := m[k]?
    return v
}

export func test_bool_float_and_int_str_maps() -> String {
    bf := Map<Bool, Float>()
    bf.set(true, 1.5)
    bf.set(false, 2.5)
    got_t := bf.get(true) ?? 0.0
    rem_f := bf.remove(false) ?? 0.0
    len_bf := bf.len()

    mut_is := Map<Int, String>()
    mut_is.set(10, "ten")
    mut_is.set(20, "twenty")
    s10 := mut_is.get(10) ?? "none"
    var s20 = ""
    switch idx_int_str(mut_is, 20) {
        case String(s): s20 = s
        case KeyError(e): s20 = "err:{e.key}"
    }

    // Optional values should not double-wrap in .get / .remove
    opt_m := Map<String, Int?>()
    opt_m.set("present_nil", nil)
    opt_m.set("present_val", 7)
    has_pn := opt_m.contains_key("present_nil")
    pn_or := opt_m.get("present_nil") ?? -9
    pv_rem := opt_m.remove("present_val") ?? -1

    return "{got_t}:{rem_f}:{len_bf}:{s10}:{s20}:{has_pn}:{pn_or}:{pv_rem}"
}
"#;
    let m = compile_source(src).expect("map program should compile");
    let mut vm = Vm::new();

    let res1 = vm.call_obj(&m, m.func_id("test_string_int_map").unwrap(), &[], &[]).unwrap();
    assert_eq!(
        match res1 {
            Obj::Str(s) => s.to_string(),
            o => panic!("{:?}", o),
        },
        "true:false:1:false:true:b,a,c,d:10:b=2;a=1;c=3;d=4;:14:6:err:missing"
    );

    let res2 = vm
        .call_obj(&m, m.func_id("test_bool_float_and_int_str_maps").unwrap(), &[], &[])
        .unwrap();
    assert_eq!(
        match res2 {
            Obj::Str(s) => s.to_string(),
            o => panic!("{:?}", o),
        },
        "1.5:2.5:1:ten:twenty:true:-9:7"
    );

    // Reject invalid Map key types
    assert!(check_source("func f() -> Map<Float, Int> { return Map<Float, Int>() }").is_err());
    assert!(check_source("func f() { m := Map.from([(1.5, 2)]) }").is_err());
    assert!(check_source("func f() -> Map<[Int], Int> { return Map<[Int], Int>() }").is_err());
}

#[test]
fn immutable_bindings_and_typed_empty_list_ctor() {
    let src = r#"
struct Item {
    id: Int
}

func make_empty<T>() -> [T] {
    return [T]()
}

func test_empty_and_var() -> String {
    ints := [Int]()
    ints.append(7)
    ints.append(8)

    strs := List<String>()
    strs.append("ok")

    items := make_empty<Item>()
    items.append(Item(id: 3))

    var total = 0
    for n in ints {
        total = total + n
    }
    first_item := items.get(0)?.id ?? 0
    slen := strs.len()
    return "{total}:{slen}:{first_item}"
}
"#;
    let m = compile_source(src).expect("typed empty list and var should compile");
    let mut vm = Vm::new();
    let res = vm
        .call_obj(&m, m.func_id("test_empty_and_var").unwrap(), &[], &[])
        .unwrap();
    match res {
        Obj::Str(s) => assert_eq!(s.as_str(), "15:1:3"),
        other => panic!("expected String, got {:?}", other),
    }

    let imm_err = check_source("func f() -> Void {\n x := 1\n x = 2\n}")
        .expect_err("reassigning := binding must fail");
    assert!(imm_err.contains("immutable"), "got: {imm_err}");

    assert!(check_source("func f(x: Int) -> Void {\n x = 2\n}").is_err());
    assert!(check_source("func f() -> Void {\n (a, b) := (1, 2)\n a = 3\n}").is_err());
    assert!(check_source("func f() -> Void {\n for i in 3 { i = 1 }\n}").is_err());
    assert!(check_source("func f() { xs := [Void]() }").is_err());
}

#[test]
fn contextual_keywords_after_dot_and_optional_member() {
    let src = r#"
import * as log from "cdt.log"

func run() -> String {
    log.error("failure logged")
    return "ok"
}
"#;
    let m = compile_source(src).expect("log.error and contextual keywords should compile");
    let mut vm = Vm::new();
    let res = vm
        .call_obj(&m, m.func_id("run").unwrap(), &[], &[])
        .unwrap();
    match res {
        Obj::Str(s) => assert_eq!(s.as_str(), "ok"),
        other => panic!("expected String, got {:?}", other),
    }

    let tokens = crate::frontend::lexer::Lexer::new(
        "func p() -> Void {\n  a.error()\n  b?.type\n  c.func\n  d.in\n  e.as\n  f.case\n  g.return\n}\n",
    )
    .tokenize_all()
    .unwrap();
    let parsed = crate::frontend::parser::Parser::new(tokens)
        .parse_program()
        .expect("contextual keywords after . and ?. should parse");
    assert_eq!(parsed.items.len(), 1);
}

#[test]
fn compound_assignments_and_strict_diagnostics() {
    let src = r#"
func run_ints() -> Int {
    var total = 10
    total += 5
    total -= 3
    total *= 4
    total /= 6
    total %= 5
    var i = 0
    while i < 4 {
        total += i
        i += 1
    }
    return total
}

func run_floats() -> Float {
    var f = 2.0
    f += 1.5
    f -= 0.5
    f *= 3.0
    f /= 2.0
    return f
}

func run_strings() -> String {
    var s = "hello"
    s += " "
    s += "world"
    return s
}
"#;
    let m = compile_source(src).expect("compound assignments should compile");
    let mut vm = Vm::new();

    // (((10+5)-3)*4)/6 % 5 = 3, then + (0+1+2+3) = 9
    let i_res = vm
        .call_scalar(&m, m.func_id("run_ints").unwrap(), &[], &[])
        .unwrap();
    assert_eq!(i_res as i64, 9);

    let f_bits = vm
        .call_scalar(&m, m.func_id("run_floats").unwrap(), &[], &[])
        .unwrap();
    assert!((f64::from_bits(f_bits) - 4.5).abs() < 1e-12);

    let s_res = vm
        .call_obj(&m, m.func_id("run_strings").unwrap(), &[], &[])
        .unwrap();
    match s_res {
        Obj::Str(s) => assert_eq!(s.as_str(), "hello world"),
        other => panic!("expected String, got {:?}", other),
    }

    // Strict rejections
    assert!(check_source("func f() { x := 1\n x += 1 }").is_err());
    assert!(check_source("const C = 1\n func f() { C += 1 }").is_err());
    assert!(check_source("func f() { var x = 1\n x += 1.5 }").is_err());
    assert!(check_source("func f() { var s = \"a\"\n s -= \"a\" }").is_err());

    let idx_err = check_source("func f() { xs := [1, 2]\n xs[0] += 1 }")
        .expect_err("index compound assign on immutable must fail");
    assert!(idx_err.contains("immutable"), "got: {idx_err}");

    let fld_err = check_source("struct P { x: Int }\n func f() { p := P(1)\n p.x += 1 }")
        .expect_err("field compound assign on immutable must fail");
    assert!(fld_err.contains("immutable"), "got: {fld_err}");
}

#[test]
fn map_literals_typing_execution_and_bundle_roundtrip() {
    let src = r#"
import * as log from "cdt.log"

error DemoError { message: String }

func accept_map(m: Map<String, Int>) -> Int {
    return m.len()
}

func return_empty() -> Map<String, Int> {
    return [:]
}

func return_union(flag: Bool) -> Map<String, Int> | DemoError {
    if !flag {
        return DemoError("nope")
    }
    return [:]
}

func match_union(r: Map<String, Int> | DemoError) -> Int {
    switch r {
        case DemoError(_): return -1
        case _: return 0
    }
    return -1
}

func put_entry<K, V>(m: Map<K, V>, k: K, v: V) -> Map<K, V> {
    m.set(k, v)
    return m
}

func test_map_literals() -> String {
    scores := ["alice": 10, "bob": 20, "alice": 30,]
    by_id := [1: "one", 2: "two"]
    flags := [true: 11, false: 22]
    ii := [1: 100, 2: 200]
    var empty_typed: Map<String, Int?> = [:]
    var with_nil: [String: Int?] = ["a": 1, "b": nil]
    var opt_empty: Map<String, Int>? = [:]
    arg_len := accept_map([:])
    ret_len := return_empty().len()
    gen := put_entry([:], "k", 99)

    var total = ii.get(1) ?? 0
    total += scores.get("alice") ?? 0
    total += gen.get("k") ?? 0
    has_nil := (with_nil.get("b") ?? 0)
    log.info("checked")

    keys := scores.keys().join(",")
    by_id_len := by_id.len()
    flags_len := flags.len()
    empty_len := empty_typed.len()
    opt_non_nil := opt_empty != nil
    u_len := match_union(return_union(true))
    return "{keys}:{total}:{by_id_len}:{flags_len}:{empty_len}:{arg_len}:{ret_len}:{has_nil}:{opt_non_nil}:{u_len}"
}
"#;
    let m = compile_source(src).expect("map literals program should compile");
    let fid = m.func_id("test_map_literals").unwrap();
    let mut vm = Vm::new();
    let res = vm.call_obj(&m, fid, &[], &[]).unwrap();
    match res {
        Obj::Str(s) => assert_eq!(s.as_str(), "alice,bob:229:2:2:0:0:0:0:true:0"),
        other => panic!("expected String, got {:?}", other),
    }

    // Verify .cdtb bundle roundtrip
    let bytes = crate::ir::bundle::encode_bundle(&m, fid, 0).expect("bundle encode");
    let (loaded, loaded_fid, _) =
        crate::ir::bundle::decode_bundle(&bytes).expect("bundle decode");
    let mut vm2 = Vm::new();
    let res2 = vm2.call_obj(&loaded, loaded_fid, &[], &[]).unwrap();
    match res2 {
        Obj::Str(s) => assert_eq!(s.as_str(), "alice,bob:229:2:2:0:0:0:0:true:0"),
        other => panic!("expected String after bundle roundtrip, got {:?}", other),
    }

    // Reject unannotated empty map, invalid keys, and mismatched entries
    assert!(check_source("func f() { m := [:] }").is_err());
    assert!(check_source("func f() { m := [[1]: \"x\"] }").is_err());
    assert!(check_source("func f() { m := [\"a\": 1, \"b\": \"two\"] }").is_err());
    assert!(check_source("func f() { m := [\"a\": 1, 2: 3] }").is_err());

    // Non-regression for lists & typed constructors
    compile_source(
        "func ok() -> Int { a := [Int]()\n b := [String: Int]()\n c := [1, 2,]\n return a.len() + b.len() + c.len() }",
    )
    .expect("typed constructors and trailing comma lists must keep working");
}

#[test]
fn optional_binding_guard_and_if_let_semantics() {
    let src = r#"
import * as cache from "cdt.cache"

struct Boxed {
    label: String
}

func use_guard(a: Int?, b: String?, c: Boxed?) -> String {
    guard x := a else {
        return "no_a"
    }
    guard s := b else {
        return "no_b:{x}"
    }
    guard bx := c else {
        return "no_c"
    }
    return "{x}:{s}:{bx.label}"
}

func use_if_let(opt: Int?, other: Int?) -> Int {
    var acc = 0
    if x := opt {
        acc += x
    } else if y := other {
        acc += y * 10
    } else {
        acc -= 1
    }
    return acc
}

func helper_guard_defer(opt: Int?, xs: [Int?]) -> Int {
    defer {
        _ok := cache.open("042_guard_defer").set("ran", "yes")
    }
    guard base := opt else {
        return -100
    }
    var sum = base
    for item in xs {
        guard v := item else {
            continue
        }
        if v < 0 {
            break
        }
        sum += v
    }
    return sum
}

func loop_guard_and_defer(items: [Int?], guard_opt: Int?) -> String {
    c := cache.open("042_guard_defer")
    _d := c.set("ran", "no")
    r := helper_guard_defer(guard_opt, items)
    ran := c.get("ran") ?? "no"
    return "{r}:{ran}"
}

func run_loop_guard() -> String {
    var xs: [Int?] = [2, nil, 5, -1, 100]
    r1 := loop_guard_and_defer(xs, 10)
    r2 := loop_guard_and_defer(xs, nil)
    return "{r1}|{r2}"
}
"#;
    let m = compile_source(src).expect("optional binding program should compile");
    let mut vm = Vm::new();

    // guard none paths and all-some path
    let empty_obj = vm.call_obj(&m, m.func_id("use_guard").unwrap(), &[], &[Obj::Empty, Obj::str("hi"), Obj::Empty]).unwrap();
    assert_eq!(empty_obj, Obj::str("no_a"));

    let mid_obj = vm.call_obj(&m, m.func_id("use_guard").unwrap(), &[], &[Obj::boxed_int(7), Obj::Empty, Obj::Empty]).unwrap();
    assert_eq!(mid_obj, Obj::str("no_b:7"));

    // if := then / else-if / else
    assert_eq!(
        vm.call_scalar(&m, m.func_id("use_if_let").unwrap(), &[], &[Obj::boxed_int(5), Obj::boxed_int(2)]).unwrap() as i64,
        5
    );
    assert_eq!(
        vm.call_scalar(&m, m.func_id("use_if_let").unwrap(), &[], &[Obj::Empty, Obj::boxed_int(3)]).unwrap() as i64,
        30
    );
    assert_eq!(
        vm.call_scalar(&m, m.func_id("use_if_let").unwrap(), &[], &[Obj::Empty, Obj::Empty]).unwrap() as i64,
        -1
    );

    assert_eq!(
        vm.call_obj(&m, m.func_id("run_loop_guard").unwrap(), &[], &[]).unwrap(),
        Obj::str("17:yes|-100:yes")
    );

    // Negative compile checks
    let non_opt_g = check_source("func f() -> Int {\n guard x := 42 else { return 0 }\n return x\n}").expect_err("guard on non-optional must fail");
    assert!(non_opt_g.contains("optional"), "got: {non_opt_g}");

    assert!(check_source("func f() { if x := \"hi\" { print(x) } }").is_err());

    let non_div_g = check_source("func f(opt: Int?) -> Int {\n guard x := opt else { print(\"oops\") }\n return x\n}").expect_err("non-diverging guard else must fail");
    assert!(non_div_g.contains("exit"), "got: {non_div_g}");

    let non_div_bool_g = check_source("func f(b: Bool) -> Int {\n guard b else { print(\"oops\") }\n return 1\n}").expect_err("non-diverging bool guard else must fail");
    assert!(non_div_bool_g.contains("exit"), "got: {non_div_bool_g}");

    // Bound variable must not be visible in else block or outside `if x := opt`
    assert!(check_source("func f(opt: Int?) -> Int {\n guard x := opt else { return x }\n return 0\n}").is_err());
    assert!(check_source("func f(opt: Int?) -> Int {\n if x := opt { return 1 } else { return x }\n return 0\n}").is_err());
    assert!(check_source("func f(opt: Int?) -> Int {\n if x := opt { print(x) }\n return x\n}").is_err());
}

#[test]
fn if_and_switch_expressions_divergence_and_temp_isolation() {
    let src = r#"
struct Pair {
    tag: String
    score: Int
}

func make_score(flag: Bool, opt: Int?, base: Int) -> Int {
    // Nested expression inside arithmetic tests temp_floor preservation
    extra := base + (if opt_v := opt {
        tmp := opt_v * 2
        tmp + 1
    } else if flag {
        return -99
    } else {
        10
    })
    return extra
}

func nested_and_map(flag: Bool, code: Int) -> String {
    var m: Map<String, Int> = if flag { [:] } else { ["k": 5] }
    p := Pair(
        tag: switch code {
            case 200..=299:
                prefix := "ok"
                if code == 201 { "{prefix}-created" } else { prefix }
            case 401, 403: "auth"
            case _: "other"
        },
        score: if flag { 1 } else { 2 },
    )
    mlen := m.len()
    return "{p.tag}:{p.score}:{mlen}"
}

func opt_nil_branch(flag: Bool) -> Int? {
    return if flag { 42 } else { nil }
}

func take_int(n: Int) -> Int {
    return n + 1
}

func both_diverge(flag: Bool) -> Int {
    (if flag { return 100 } else { return 200 })
    return take_int(if flag { return 1 } else { return 2 })
}
"#;
    let m = compile_source(src).expect("if/switch expression program should compile");
    let mut vm = Vm::new();

    assert_eq!(
        vm.call_scalar(&m, m.func_id("make_score").unwrap(), &[0, 5], &[Obj::boxed_int(3)]).unwrap() as i64,
        12
    );
    assert_eq!(
        vm.call_scalar(&m, m.func_id("make_score").unwrap(), &[1, 5], &[Obj::Empty]).unwrap() as i64,
        -99
    );
    assert_eq!(
        vm.call_scalar(&m, m.func_id("make_score").unwrap(), &[0, 5], &[Obj::Empty]).unwrap() as i64,
        15
    );

    assert_eq!(
        vm.call_obj(&m, m.func_id("nested_and_map").unwrap(), &[1, 201], &[]).unwrap(),
        Obj::str("ok-created:1:0")
    );
    assert_eq!(
        vm.call_obj(&m, m.func_id("nested_and_map").unwrap(), &[0, 403], &[]).unwrap(),
        Obj::str("auth:2:1")
    );

    assert_eq!(
        vm.call_obj(&m, m.func_id("opt_nil_branch").unwrap(), &[1], &[]).unwrap(),
        Obj::boxed_int(42)
    );
    assert_eq!(
        vm.call_obj(&m, m.func_id("opt_nil_branch").unwrap(), &[0], &[]).unwrap(),
        Obj::Empty
    );
    assert_eq!(
        vm.call_scalar(&m, m.func_id("both_diverge").unwrap(), &[1], &[]).unwrap() as i64,
        100
    );

    // Negative checks
    assert!(check_source("func f(c: Bool) -> Int { return if c { 1 } }").is_err());
    assert!(check_source("func f(c: Bool) -> Int { x := if c { 1 } else { \"bad\" }\n return 0 }").is_err());
    assert!(check_source("func f(c: Bool) -> Int { return if c { x := 1 } else { 2 } }").is_err());
    assert!(check_source("func f(x: Int?) -> Int { return switch x { case nil: 0 } }").is_err());
}

#[test]
fn switch_literals_ranges_multi_cases_exhaustiveness_and_bundle() {
    let src = r#"
enum Color {
    Red,
    Green,
    Blue,
}

enum Shape {
    Point,
    Circle(r: Int),
}

func dense_code(n: Int) -> String {
    return switch n {
        case -1: "neg"
        case 0..=2: "low"
        case 3..5: "mid"
        case 6, 7: "high"
        case _: "other"
    }
}

func classify_method(m: String) -> String {
    return switch m {
        case "GET": "read"
        case "POST", "PUT", "PATCH": "write"
        case _: "other"
    }
}

func flip_bool(b: Bool) -> Int {
    return switch b {
        case true: 1
        case false: 0
    }
}

func classify_enums(c: Color, s: Shape) -> String {
    cname := switch c {
        case Color.Red, Color.Blue: "rb"
        case Color.Green: "g"
    }
    sname := switch s {
        case Shape.Point, Shape.Circle(_): "shape"
    }
    return "{cname}:{sname}"
}

func run_bundle(n: Int, c: Color) -> String {
    guard v := if n > 0 { n * 10 } else { nil } else {
        dc_neg := dense_code(n)
        return "neg:{dc_neg}"
    }
    dc := dense_code(n)
    mc := classify_method("PUT")
    fb := flip_bool(true)
    ec := classify_enums(c, Shape.Point)
    return "{v}:{dc}:{mc}:{fb}:{ec}"
}
"#;
    let m = compile_source(src).expect("switch patterns program should compile");
    let dense_fid = m.func_id("dense_code").unwrap();
    assert!(
        m.functions[dense_fid as usize]
            .ops
            .iter()
            .any(|op| matches!(op, crate::vm::opcode::Op::SwitchIntImm { .. })),
        "dense integer literal/range switch should emit SwitchIntImm"
    );

    let fid = m.func_id("run_bundle").unwrap();
    let mut vm = Vm::new();
    let r1 = vm.call_obj(&m, fid, &[4, 0], &[]).unwrap();
    assert_eq!(r1, Obj::str("40:mid:write:1:rb:shape"));
    let r2 = vm.call_obj(&m, fid, &[(-1i64) as u64, 1], &[]).unwrap();
    assert_eq!(r2, Obj::str("neg:neg"));

    // .cdtb bundle roundtrip
    let bytes = crate::ir::bundle::encode_bundle(&m, fid, 0).expect("bundle encode");
    let (loaded, loaded_fid, _) =
        crate::ir::bundle::decode_bundle(&bytes).expect("bundle decode");
    let mut vm2 = Vm::new();
    assert_eq!(
        vm2.call_obj(&loaded, loaded_fid, &[7, 2], &[]).unwrap(),
        Obj::str("70:high:write:1:rb:shape")
    );

    // Exhaustiveness & pattern validation failures
    assert!(check_source("func f(n: Int) -> Int { switch n { case 1: return 1 }\n return 0 }").is_err());
    assert!(check_source("func f(s: String) -> Int { switch s { case \"a\": return 1 }\n return 0 }").is_err());
    assert!(check_source("func f(b: Bool) -> Int { switch b { case true: return 1 }\n return 0 }").is_err());
    assert!(check_source("func f(n: Int) -> Int { switch n { case 5..=3: return 1\n case _: return 0 } }").is_err());
    assert!(check_source("func f(n: Int) -> Int { switch n { case 5..5: return 1\n case _: return 0 } }").is_err());
    assert!(check_source("func f(n: Int) -> Int { switch n { case \"x\": return 1\n case _: return 0 } }").is_err());
    assert!(check_source("func f(x: Int | String) -> Int { return switch x { case Int(a), String(b): 1 } }").is_err());
}

#[test]
fn methods_interfaces_bounds_and_cross_module_bundle() {
    let src = r#"
interface Printable {
    func format(self) -> String
}

interface Hashable {
    func code(self) -> Int
}

interface Combinable {
    func combine(self, other: Self) -> Self
}

struct Point {
    x: Int
    y: Int
}

impl Point {
    func origin() -> Point {
        return Self(x: 0, y: 0)
    }

    func translated(self, dx: Int, dy: Int) -> Self {
        return Point(x: self.x + dx, y: self.y + dy)
    }
}

impl Printable for Point {
    func format(self) -> String {
        return "({self.x},{self.y})"
    }
}

impl Hashable for Point {
    func code(self) -> Int {
        return self.x * 31 + self.y
    }
}

impl Combinable for Point {
    func combine(self, other: Self) -> Self {
        return Point(x: self.x + other.x, y: self.y + other.y)
    }
}

enum Color {
    Red
    Blue
}

impl Printable for Color {
    func format(self) -> String {
        return switch self {
            case Color.Red: "red"
            case Color.Blue: "blue"
        }
    }
}

enum Shape {
    Unit
    Circle(r: Int)
}

impl Shape {
    func unit() -> Shape {
        return Shape.Unit
    }
    func area_approx(self) -> Int {
        return switch self {
            case Shape.Unit: 1
            case Shape.Circle(r): r * r * 3
        }
    }
}

impl Printable for Int {
    func format(self) -> String {
        return "{self}"
    }
}

struct Box<T> {
    val: T
}

impl<T> Box<T> {
    func make(val: T) -> Box<T> {
        return Self(val: val)
    }
    func unbox(self) -> T {
        return self.val
    }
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

struct Labelled<T: Printable + Hashable> {
    item: T
    tag: String
}

func show_and_hash<T: Printable + Hashable>(x: T) -> String {
    s := x.format()
    h := x.code()
    return "{s}#{h}"
}

export func main() -> String {
    p0 := Point.origin()
    p1 := p0.translated(2, 3)
    p2 := p1.combine(Point(x: 1, y: 4))
    lbl := Labelled(item: p2, tag: "pt")
    sh := show_and_hash(lbl.item)
    b1 := Box.make(7)
    b2 := b1.map<Point>((n: Int) => Point(x: n, y: 1))
    bf := b2.format()
    bf_int := b1.format()
    c := Color.Red.format()
    s1 := Shape.unit().area_approx()
    s2 := Shape.Circle(2).area_approx()
    return "{sh}|{bf}|{bf_int}|{c}|{s1}:{s2}"
}
"#;
    let m = compile_source(src).expect("methods & interfaces program should compile");
    let fid = m.func_id("main").unwrap();
    let mut vm = Vm::new();
    let out = vm.call_obj(&m, fid, &[], &[]).unwrap();
    assert_eq!(out, Obj::str("(3,7)#100|Box((7,1))|Box(7)|red|1:12"));

    // .cdtb bundle roundtrip
    let bytes = crate::ir::bundle::encode_bundle(&m, fid, 0).expect("bundle encode");
    let (loaded, loaded_fid, _) =
        crate::ir::bundle::decode_bundle(&bytes).expect("bundle decode");
    let mut vm2 = Vm::new();
    assert_eq!(
        vm2.call_obj(&loaded, loaded_fid, &[], &[]).unwrap(),
        Obj::str("(3,7)#100|Box((7,1))|Box(7)|red|1:12")
    );

    // Cross-module export interface & struct + impl
    let mut modules = HashMap::new();
    modules.insert(
        "./shapes",
        r#"
export interface Measurable {
    func measure(self) -> Int
}
export struct Rect { w: Int, h: Int }
impl Rect {
    func square(s: Int) -> Rect {
        return Rect(w: s, h: s)
    }
}
impl Measurable for Rect {
    func measure(self) -> Int {
        return self.w * self.h
    }
}
"#,
    );
    let cross_main = r#"
import { Measurable, Rect } from "./shapes"
func doubled<T: Measurable>(x: T) -> Int {
    return x.measure() * 2
}
export func main() -> Int {
    r := Rect.square(5)
    return doubled(r)
}
"#;
    let cm = compile_with_modules(cross_main, &modules)
        .expect("cross-module interface + impl should compile");
    let mut cvm = Vm::new();
    assert_eq!(
        cvm.call_scalar(&cm, cm.func_id("main").unwrap(), &[], &[])
            .unwrap(),
        50
    );

    // Negative rejections
    assert!(check_source(
        "interface I { func f(self) -> Int }\nstruct S { x: Int }\nimpl I for S {}"
    ).is_err());
    assert!(check_source(
        "interface I { func f(self) -> Int }\nstruct S { x: Int }\nimpl I for S { func f(self) -> String { return \"\" } }"
    ).is_err());
    assert!(check_source(
        "interface I { func f(self) -> Int }\nstruct S { x: Int }\nimpl I for S { func f() -> Int { return 1 } }"
    ).is_err());
    assert!(check_source(
        "interface I { func f(self) -> Int }\nstruct S { x: Int }\nimpl I for S { func f(self) -> Int { return 1 } func extra(self) -> Int { return 2 } }"
    ).is_err());
    assert!(check_source(
        "interface I { func f(self) -> Int }\nfunc g<T: I>(x: T) -> Int { return x.f() }\nstruct S { x: Int }\nfunc main() -> Int { return g(S(x: 1)) }"
    ).is_err());
    assert!(check_source(
        "interface I { func f(self) -> Int }\nstruct Box<T: I> { v: T }\nfunc main() -> Void { b := Box(v: 1) }"
    ).is_err());
    assert!(check_source(
        "struct S { x: Int }\nimpl S { func origin() -> S { return S(x: 0) } }\nfunc main() -> Void { s := S(x: 1)\n x := s.origin() }"
    ).is_err());
    assert!(check_source(
        "struct S { x: Int }\nimpl S { func val(self) -> Int { return self.x } }\nfunc main() -> Int { return S.val() }"
    ).is_err());
    assert!(check_source(
        "func g<T: MissingIface>(x: T) -> T { return x }"
    ).is_err());
}
