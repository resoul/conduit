use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};

use crate::vm::value::{FxBuildHasher, MapKey, MapVal, Obj, OrderedMap, SCHEMA_METRICS_ERROR, StructData};

pub const METRICS_COUNTER: u8 = 0;
pub const METRICS_GAUGE: u8 = 1;
pub const METRICS_HISTOGRAM: u8 = 2;
pub const METRICS_RENDER: u8 = 3;
pub const METRICS_RESET: u8 = 4;
pub const METRICS_COUNTER_INC: u8 = 5;
pub const METRICS_COUNTER_ADD: u8 = 6;
pub const METRICS_GAUGE_SET: u8 = 7;
pub const METRICS_GAUGE_INC: u8 = 8;
pub const METRICS_GAUGE_DEC: u8 = 9;
pub const METRICS_GAUGE_ADD: u8 = 10;
pub const METRICS_HISTOGRAM_OBSERVE: u8 = 11;

pub const MAX_METRIC_NAME_LEN: usize = 128;
pub const MAX_SERIES_PER_METRIC: usize = 4096;
pub const MAX_HISTOGRAM_BUCKETS: usize = 256;

pub const DEFAULT_HTTP_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

pub type LabelPairs = Vec<(String, String)>;
pub type MetricsErr = (String, String);

#[cfg(test)]
#[allow(dead_code)]
pub(crate) static TEST_METRICS_RESET_LOCK: Mutex<()> = Mutex::new(());

static GLOBAL_METRICS: LazyLock<RwLock<MetricsRegistry>> =
    LazyLock::new(|| RwLock::new(MetricsRegistry::new()));

#[inline]
pub fn make_metrics_error(kind: &str, message: impl Into<String>) -> Obj {
    let mut s = StructData::new(SCHEMA_METRICS_ERROR, 0, 2);
    s.set_obj(0, Obj::str(kind));
    s.set_obj(1, Obj::str(message));
    Obj::Record(Arc::new(s))
}

#[inline]
pub fn make_metrics_handle(schema_id: u32, id: u64) -> Obj {
    let mut s = StructData::new(schema_id, 1, 0);
    s.set_scalar(0, id);
    Obj::Record(Arc::new(s))
}

pub fn is_valid_ident_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_METRIC_NAME_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

pub fn validate_metric_name(name: &str) -> Result<(), (String, String)> {
    if !is_valid_ident_name(name) {
        return Err((
            "invalid_name".to_string(),
            format!(
                "Invalid metric name '{}': must match [a-zA-Z_][a-zA-Z0-9_]* (1..={} bytes)",
                name, MAX_METRIC_NAME_LEN
            ),
        ));
    }
    Ok(())
}

pub fn validate_label_name(name: &str, is_histogram: bool) -> Result<(), (String, String)> {
    if !is_valid_ident_name(name) || name.starts_with("__") {
        return Err((
            "invalid_label".to_string(),
            format!(
                "Invalid label name '{}': must match [a-zA-Z_][a-zA-Z0-9_]* and must not start with '__'",
                name
            ),
        ));
    }
    if is_histogram && name == "le" {
        return Err((
            "invalid_label".to_string(),
            "Invalid label name 'le': reserved for histogram buckets".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_buckets(buckets: &[f64]) -> Result<Vec<f64>, (String, String)> {
    if buckets.is_empty() || buckets.len() > MAX_HISTOGRAM_BUCKETS {
        return Err((
            "invalid_buckets".to_string(),
            format!(
                "Histogram buckets must have between 1 and {} finite upper bounds",
                MAX_HISTOGRAM_BUCKETS
            ),
        ));
    }
    let mut out = Vec::with_capacity(buckets.len());
    let mut prev = f64::NEG_INFINITY;
    for &b in buckets {
        if !b.is_finite() {
            return Err((
                "invalid_buckets".to_string(),
                "Histogram bucket bounds must be finite numbers".to_string(),
            ));
        }
        if b <= prev {
            return Err((
                "invalid_buckets".to_string(),
                "Histogram bucket bounds must be strictly increasing".to_string(),
            ));
        }
        prev = b;
        out.push(b);
    }
    Ok(out)
}

fn atomic_add_f64(target: &AtomicU64, delta: f64) {
    let mut cur = target.load(Ordering::Relaxed);
    loop {
        let next = (f64::from_bits(cur) + delta).to_bits();
        match target.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

fn push_escaped_help(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push(' '),
            c => out.push(c),
        }
    }
}

fn push_escaped_label_val(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

fn format_prom_f64(out: &mut String, v: f64) {
    let clean = if v == 0.0 { 0.0 } else { v };
    let _ = write!(out, "{}", clean);
}

#[derive(Debug, Clone, PartialEq)]
enum MetricKind {
    Counter,
    Gauge,
    Histogram { buckets: Vec<f64> },
}

impl MetricKind {
    fn type_name(&self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram { .. } => "histogram",
        }
    }

    fn is_histogram(&self) -> bool {
        matches!(self, Self::Histogram { .. })
    }
}

#[derive(Debug, Clone)]
enum SeriesState {
    Scalar(f64),
    Histogram {
        /// Exact counts per bin (indices `0..buckets.len()`) + overflow (`buckets.len()`).
        bin_counts: Vec<u64>,
        sum: f64,
        count: u64,
    },
}

#[derive(Debug)]
struct MetricEntry {
    id: u64,
    name: String,
    help: String,
    kind: MetricKind,
    unlabeled_bits: AtomicU64,
    has_unlabeled: AtomicBool,
    unlabeled_hist: Mutex<Option<(Vec<u64>, f64, u64)>>,
    series: Mutex<HashMap<LabelPairs, SeriesState, FxBuildHasher>>,
}

impl MetricEntry {
    fn new(id: u64, name: String, help: String, kind: MetricKind) -> Self {
        Self {
            id,
            name,
            help,
            kind,
            unlabeled_bits: AtomicU64::new(0.0f64.to_bits()),
            has_unlabeled: AtomicBool::new(false),
            unlabeled_hist: Mutex::new(None),
            series: Mutex::new(HashMap::with_hasher(FxBuildHasher)),
        }
    }

    fn record_scalar_add(&self, delta: f64, labels: Option<&Vec<(String, String)>>) -> Result<(), (String, String)> {
        match labels {
            None => {
                atomic_add_f64(&self.unlabeled_bits, delta);
                self.has_unlabeled.store(true, Ordering::Release);
                Ok(())
            }
            Some(key) => {
                let mut map = self.series.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(SeriesState::Scalar(val)) = map.get_mut(key) {
                    *val += delta;
                    return Ok(());
                }
                if map.len() >= MAX_SERIES_PER_METRIC {
                    return Err((
                        "cardinality_limit".to_string(),
                        format!(
                            "Metric '{}' exceeded maximum label series limit ({})",
                            self.name, MAX_SERIES_PER_METRIC
                        ),
                    ));
                }
                map.insert(key.clone(), SeriesState::Scalar(delta));
                Ok(())
            }
        }
    }

    fn record_scalar_set(&self, value: f64, labels: Option<&Vec<(String, String)>>) -> Result<(), (String, String)> {
        match labels {
            None => {
                self.unlabeled_bits.store(value.to_bits(), Ordering::Relaxed);
                self.has_unlabeled.store(true, Ordering::Release);
                Ok(())
            }
            Some(key) => {
                let mut map = self.series.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(SeriesState::Scalar(val)) = map.get_mut(key) {
                    *val = value;
                    return Ok(());
                }
                if map.len() >= MAX_SERIES_PER_METRIC {
                    return Err((
                        "cardinality_limit".to_string(),
                        format!(
                            "Metric '{}' exceeded maximum label series limit ({})",
                            self.name, MAX_SERIES_PER_METRIC
                        ),
                    ));
                }
                map.insert(key.clone(), SeriesState::Scalar(value));
                Ok(())
            }
        }
    }

    fn record_histogram(&self, value: f64, labels: Option<&Vec<(String, String)>>) -> Result<(), (String, String)> {
        let MetricKind::Histogram { buckets } = &self.kind else {
            return Err((
                "type_conflict".to_string(),
                format!("Metric '{}' is not a Histogram", self.name),
            ));
        };
        let bin_idx = buckets.partition_point(|&b| value > b);
        match labels {
            None => {
                let mut guard = self.unlabeled_hist.lock().unwrap_or_else(|e| e.into_inner());
                let entry = guard.get_or_insert_with(|| (vec![0u64; buckets.len() + 1], 0.0, 0));
                entry.0[bin_idx] += 1;
                entry.1 += value;
                entry.2 += 1;
                Ok(())
            }
            Some(key) => {
                let mut map = self.series.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(SeriesState::Histogram {
                    bin_counts,
                    sum,
                    count,
                }) = map.get_mut(key)
                {
                    bin_counts[bin_idx] += 1;
                    *sum += value;
                    *count += 1;
                    return Ok(());
                }
                if map.len() >= MAX_SERIES_PER_METRIC {
                    return Err((
                        "cardinality_limit".to_string(),
                        format!(
                            "Metric '{}' exceeded maximum label series limit ({})",
                            self.name, MAX_SERIES_PER_METRIC
                        ),
                    ));
                }
                let mut bin_counts = vec![0u64; buckets.len() + 1];
                bin_counts[bin_idx] = 1;
                map.insert(
                    key.clone(),
                    SeriesState::Histogram {
                        bin_counts,
                        sum: value,
                        count: 1,
                    },
                );
                Ok(())
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct MetricsRegistry {
    next_id: u64,
    by_name: HashMap<String, usize, FxBuildHasher>,
    entries: Vec<Arc<MetricEntry>>,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            by_name: HashMap::with_hasher(FxBuildHasher),
            entries: Vec::new(),
        }
    }

    fn register(
        &mut self,
        name: &str,
        help: &str,
        kind: MetricKind,
    ) -> Result<u64, (String, String)> {
        validate_metric_name(name)?;
        if let Some(&idx) = self.by_name.get(name) {
            let existing = &self.entries[idx];
            if existing.kind != kind {
                return Err((
                    "type_conflict".to_string(),
                    format!(
                        "Metric '{}' already registered as {} (cannot re-register with different type or buckets)",
                        name,
                        existing.kind.type_name()
                    ),
                ));
            }
            return Ok(existing.id);
        }
        let id = self.next_id;
        self.next_id += 1;
        let idx = self.entries.len();
        self.entries
            .push(Arc::new(MetricEntry::new(id, name.to_string(), help.to_string(), kind)));
        self.by_name.insert(name.to_string(), idx);
        Ok(id)
    }

    pub fn register_counter(&mut self, name: &str, help: &str) -> Result<u64, (String, String)> {
        self.register(name, help, MetricKind::Counter)
    }

    pub fn register_gauge(&mut self, name: &str, help: &str) -> Result<u64, (String, String)> {
        self.register(name, help, MetricKind::Gauge)
    }

    pub fn register_histogram(
        &mut self,
        name: &str,
        help: &str,
        buckets: Vec<f64>,
    ) -> Result<u64, (String, String)> {
        let validated = validate_buckets(&buckets)?;
        self.register(name, help, MetricKind::Histogram { buckets: validated })
    }

    fn get_entry(&self, id: u64) -> Option<Arc<MetricEntry>> {
        if id == 0 {
            return None;
        }
        self.entries
            .get((id - 1) as usize)
            .filter(|e| e.id == id)
            .cloned()
    }

    pub fn counter_add(
        &self,
        id: u64,
        delta: f64,
        labels: Option<&[(String, String)]>,
    ) -> Result<(), (String, String)> {
        if !delta.is_finite() || delta < 0.0 {
            return Err((
                "invalid_value".to_string(),
                "Counter.add requires a finite non-negative number".to_string(),
            ));
        }
        let Some(entry) = self.get_entry(id) else {
            return Err((
                "stale_metric".to_string(),
                "Counter handle refers to a reset or unknown metric".to_string(),
            ));
        };
        let norm = normalize_label_slice(labels, false)?;
        entry.record_scalar_add(delta, norm.as_ref())
    }

    pub fn gauge_set(
        &self,
        id: u64,
        value: f64,
        labels: Option<&[(String, String)]>,
    ) -> Result<(), (String, String)> {
        if !value.is_finite() {
            return Err((
                "invalid_value".to_string(),
                "Gauge value must be a finite number".to_string(),
            ));
        }
        let Some(entry) = self.get_entry(id) else {
            return Err((
                "stale_metric".to_string(),
                "Gauge handle refers to a reset or unknown metric".to_string(),
            ));
        };
        let norm = normalize_label_slice(labels, false)?;
        entry.record_scalar_set(value, norm.as_ref())
    }

    pub fn gauge_add(
        &self,
        id: u64,
        delta: f64,
        labels: Option<&[(String, String)]>,
    ) -> Result<(), (String, String)> {
        if !delta.is_finite() {
            return Err((
                "invalid_value".to_string(),
                "Gauge delta must be a finite number".to_string(),
            ));
        }
        let Some(entry) = self.get_entry(id) else {
            return Err((
                "stale_metric".to_string(),
                "Gauge handle refers to a reset or unknown metric".to_string(),
            ));
        };
        let norm = normalize_label_slice(labels, false)?;
        entry.record_scalar_add(delta, norm.as_ref())
    }

    pub fn histogram_observe(
        &self,
        id: u64,
        value: f64,
        labels: Option<&[(String, String)]>,
    ) -> Result<(), (String, String)> {
        if !value.is_finite() {
            return Err((
                "invalid_value".to_string(),
                "Histogram observation must be a finite number".to_string(),
            ));
        }
        let Some(entry) = self.get_entry(id) else {
            return Err((
                "stale_metric".to_string(),
                "Histogram handle refers to a reset or unknown metric".to_string(),
            ));
        };
        let norm = normalize_label_slice(labels, entry.kind.is_histogram())?;
        entry.record_histogram(value, norm.as_ref())
    }

    pub fn render_prometheus(&self) -> String {
        let mut sorted: Vec<&Arc<MetricEntry>> = self.entries.iter().collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = String::with_capacity(sorted.len() * 160);
        for (idx, entry) in sorted.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            if !entry.help.is_empty() {
                out.push_str("# HELP ");
                out.push_str(&entry.name);
                out.push(' ');
                push_escaped_help(&mut out, &entry.help);
                out.push('\n');
            }
            out.push_str("# TYPE ");
            out.push_str(&entry.name);
            out.push(' ');
            out.push_str(entry.kind.type_name());
            out.push('\n');

            match &entry.kind {
                MetricKind::Counter | MetricKind::Gauge => {
                    let has_unlabeled = entry.has_unlabeled.load(Ordering::Acquire);
                    let unlabeled_val = f64::from_bits(entry.unlabeled_bits.load(Ordering::Relaxed));
                    let map = entry.series.lock().unwrap_or_else(|e| e.into_inner());
                    if has_unlabeled {
                        out.push_str(&entry.name);
                        out.push(' ');
                        format_prom_f64(&mut out, unlabeled_val);
                        out.push('\n');
                    }
                    let mut pairs: Vec<(&Vec<(String, String)>, f64)> = map
                        .iter()
                        .filter_map(|(k, v)| match v {
                            SeriesState::Scalar(val) => Some((k, *val)),
                            _ => None,
                        })
                        .collect();
                    pairs.sort_by(|a, b| a.0.cmp(b.0));
                    for (labels, val) in pairs {
                        out.push_str(&entry.name);
                        write_labels(&mut out, labels, None);
                        out.push(' ');
                        format_prom_f64(&mut out, val);
                        out.push('\n');
                    }
                }
                MetricKind::Histogram { buckets } => {
                    let unl_guard = entry.unlabeled_hist.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some((bins, sum, count)) = unl_guard.as_ref() {
                        write_histogram_series(&mut out, &entry.name, &[], buckets, bins, *sum, *count);
                    }
                    drop(unl_guard);

                    let map = entry.series.lock().unwrap_or_else(|e| e.into_inner());
                    type HistPair<'a> = (&'a LabelPairs, &'a Vec<u64>, f64, u64);
                    let mut pairs: Vec<HistPair<'_>> = map
                        .iter()
                        .filter_map(|(k, v)| match v {
                            SeriesState::Histogram {
                                bin_counts,
                                sum,
                                count,
                            } => Some((k, bin_counts, *sum, *count)),
                            _ => None,
                        })
                        .collect();
                    pairs.sort_by(|a, b| a.0.cmp(b.0));
                    for (labels, bins, sum, count) in pairs {
                        write_histogram_series(&mut out, &entry.name, labels, buckets, bins, sum, count);
                    }
                }
            }
        }
        out
    }

    pub fn reset(&mut self) {
        self.next_id = 1;
        self.by_name.clear();
        self.entries.clear();
    }
}

fn normalize_label_slice(
    labels: Option<&[(String, String)]>,
    is_histogram: bool,
) -> Result<Option<LabelPairs>, MetricsErr> {
    let Some(slice) = labels else {
        return Ok(None);
    };
    if slice.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(slice.len());
    for (k, v) in slice {
        validate_label_name(k, is_histogram)?;
        out.push((k.clone(), v.clone()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    Ok(Some(out))
}

fn write_labels(out: &mut String, labels: &[(String, String)], extra: Option<(&str, &str)>) {
    if labels.is_empty() && extra.is_none() {
        return;
    }
    out.push('{');
    let mut first = true;
    for (k, v) in labels {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(k);
        out.push_str("=\"");
        push_escaped_label_val(out, v);
        out.push('"');
    }
    if let Some((ek, ev)) = extra {
        if !first {
            out.push(',');
        }
        out.push_str(ek);
        out.push_str("=\"");
        push_escaped_label_val(out, ev);
        out.push('"');
    }
    out.push('}');
}

fn write_histogram_series(
    out: &mut String,
    name: &str,
    labels: &[(String, String)],
    buckets: &[f64],
    bin_counts: &[u64],
    sum: f64,
    count: u64,
) {
    let mut cumulative = 0u64;
    let mut bound_buf = String::with_capacity(24);
    for (i, &bound) in buckets.iter().enumerate() {
        cumulative += bin_counts.get(i).copied().unwrap_or(0);
        bound_buf.clear();
        format_prom_f64(&mut bound_buf, bound);
        out.push_str(name);
        out.push_str("_bucket");
        write_labels(out, labels, Some(("le", &bound_buf)));
        let _ = writeln!(out, " {}", cumulative);
    }
    out.push_str(name);
    out.push_str("_bucket");
    write_labels(out, labels, Some(("le", "+Inf")));
    let _ = writeln!(out, " {}", count);

    out.push_str(name);
    out.push_str("_sum");
    write_labels(out, labels, None);
    out.push(' ');
    format_prom_f64(out, sum);
    out.push('\n');

    out.push_str(name);
    out.push_str("_count");
    write_labels(out, labels, None);
    let _ = writeln!(out, " {}", count);
}

pub fn labels_from_ordered_map(
    map: &OrderedMap,
    is_histogram: bool,
) -> Result<Option<LabelPairs>, MetricsErr> {
    if map.entries.is_empty() {
        return Ok(None);
    }
    let mut pairs = Vec::with_capacity(map.entries.len());
    for (k, v) in &map.entries {
        let MapKey::Str(ks) = k else {
            return Err((
                "invalid_label".to_string(),
                "Metric labels must use String keys".to_string(),
            ));
        };
        let key_str = ks.as_str();
        validate_label_name(key_str, is_histogram)?;
        let val_str = match v {
            MapVal::Obj(Obj::Str(s)) => s.as_str().to_string(),
            MapVal::Obj(other) => other.format_obj(),
            MapVal::Scalar(s) => (*s as i64).to_string(),
            MapVal::Float(f) => crate::vm::value::format_float(*f),
            MapVal::Bool(b) => b.to_string(),
        };
        pairs.push((key_str.to_string(), val_str));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Some(pairs))
}

// --- Process-wide convenience wrappers used by exec_metrics + HTTP observability ---

pub fn register_counter(name: &str, help: &str) -> Result<u64, (String, String)> {
    GLOBAL_METRICS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .register_counter(name, help)
}

pub fn register_gauge(name: &str, help: &str) -> Result<u64, (String, String)> {
    GLOBAL_METRICS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .register_gauge(name, help)
}

pub fn register_histogram(
    name: &str,
    help: &str,
    buckets: Vec<f64>,
) -> Result<u64, (String, String)> {
    GLOBAL_METRICS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .register_histogram(name, help, buckets)
}

pub fn counter_add(
    id: u64,
    delta: f64,
    labels: Option<&[(String, String)]>,
) -> Result<(), (String, String)> {
    GLOBAL_METRICS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .counter_add(id, delta, labels)
}

pub fn gauge_set(
    id: u64,
    value: f64,
    labels: Option<&[(String, String)]>,
) -> Result<(), (String, String)> {
    GLOBAL_METRICS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .gauge_set(id, value, labels)
}

pub fn gauge_add(
    id: u64,
    delta: f64,
    labels: Option<&[(String, String)]>,
) -> Result<(), (String, String)> {
    GLOBAL_METRICS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .gauge_add(id, delta, labels)
}

pub fn histogram_observe(
    id: u64,
    value: f64,
    labels: Option<&[(String, String)]>,
) -> Result<(), (String, String)> {
    GLOBAL_METRICS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .histogram_observe(id, value, labels)
}

pub fn render_prometheus() -> String {
    GLOBAL_METRICS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .render_prometheus()
}

pub fn reset_all() {
    GLOBAL_METRICS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .reset();
}

fn ensure_entry(name: &str, help: &str, kind: MetricKind) -> Option<Arc<MetricEntry>> {
    {
        let reg = GLOBAL_METRICS.read().unwrap_or_else(|e| e.into_inner());
        if let Some(&idx) = reg.by_name.get(name) {
            let entry = &reg.entries[idx];
            if entry.kind == kind {
                return Some(Arc::clone(entry));
            }
            return None;
        }
    }
    let mut reg = GLOBAL_METRICS.write().unwrap_or_else(|e| e.into_inner());
    let id = reg.register(name, help, kind).ok()?;
    reg.get_entry(id)
}

pub(crate) fn http_in_flight_inc() {
    if let Some(entry) = ensure_entry(
        "http_in_flight_requests",
        "Current number of in-flight HTTP requests",
        MetricKind::Gauge,
    ) {
        let _ = entry.record_scalar_add(1.0, None);
    }
}

pub(crate) fn http_in_flight_dec() {
    if let Some(entry) = ensure_entry(
        "http_in_flight_requests",
        "Current number of in-flight HTTP requests",
        MetricKind::Gauge,
    ) {
        let _ = entry.record_scalar_add(-1.0, None);
    }
}

pub(crate) fn record_http_request(method: &str, route: &str, status: i64, duration_secs: f64) {
    let status_str = status.to_string();
    let req_labels = vec![
        ("method".to_string(), method.to_string()),
        ("path".to_string(), route.to_string()),
        ("status".to_string(), status_str),
    ];
    if let Some(entry) = ensure_entry(
        "http_requests_total",
        "Total HTTP requests processed",
        MetricKind::Counter,
    ) {
        let _ = entry.record_scalar_add(1.0, Some(&req_labels));
    }
    if duration_secs.is_finite()
        && duration_secs >= 0.0
        && let Some(entry) = ensure_entry(
            "http_request_duration_seconds",
            "HTTP request latency in seconds",
            MetricKind::Histogram {
                buckets: DEFAULT_HTTP_BUCKETS.to_vec(),
            },
        )
    {
        let hist_labels = vec![
            ("method".to_string(), method.to_string()),
            ("path".to_string(), route.to_string()),
        ];
        let _ = entry.record_histogram(duration_secs, Some(&hist_labels));
    }
}

pub(crate) fn record_http_rejected(reason: &str) {
    if let Some(entry) = ensure_entry(
        "http_rejected_total",
        "Total HTTP requests rejected before completion",
        MetricKind::Counter,
    ) {
        let labels = vec![("reason".to_string(), reason.to_string())];
        let _ = entry.record_scalar_add(1.0, Some(&labels));
    }
}

pub(crate) fn task_active_add(delta: f64) {
    if let Some(entry) = ensure_entry(
        "conduit_tasks_active",
        "Current number of active spawned VM tasks",
        MetricKind::Gauge,
    ) {
        let _ = entry.record_scalar_add(delta, None);
    }
}

#[allow(dead_code)]
pub(crate) fn task_transport_add(delta: f64) {
    if let Some(entry) = ensure_entry(
        "conduit_tasks_transport_active",
        "Current number of active transport driver threads tracked separately from task limits",
        MetricKind::Gauge,
    ) {
        let _ = entry.record_scalar_add(delta, None);
    }
}

pub(crate) fn task_completed_inc() {
    if let Some(entry) = ensure_entry(
        "conduit_tasks_completed_total",
        "Total spawned VM tasks completed normally",
        MetricKind::Counter,
    ) {
        let _ = entry.record_scalar_add(1.0, None);
    }
}

pub(crate) fn task_cancelled_inc() {
    if let Some(entry) = ensure_entry(
        "conduit_tasks_cancelled_total",
        "Total spawned VM tasks terminated after cancellation",
        MetricKind::Counter,
    ) {
        let _ = entry.record_scalar_add(1.0, None);
    }
}

pub(crate) fn task_rejected_inc(reason: &str) {
    if let Some(entry) = ensure_entry(
        "conduit_tasks_rejected_total",
        "Total VM task spawns rejected before running",
        MetricKind::Counter,
    ) {
        let labels = vec![("reason".to_string(), reason.to_string())];
        let _ = entry.record_scalar_add(1.0, Some(&labels));
    }
}

pub(crate) fn app_shutdown_unfinished_add(count: usize) {
    if count > 0
        && let Some(entry) = ensure_entry(
            "conduit_app_shutdown_tasks_unfinished_total",
            "Spawned tasks still active after app shutdown deadline and cleanup reserve",
            MetricKind::Counter,
        )
    {
        let _ = entry.record_scalar_add(count as f64, None);
    }
}

pub(crate) fn grpc_connections_add(delta: f64) {
    if let Some(entry) = ensure_entry(
        "conduit_grpc_connections_active",
        "Current number of active HTTP/2 gRPC connections",
        MetricKind::Gauge,
    ) {
        let _ = entry.record_scalar_add(delta, None);
    }
}

pub(crate) fn grpc_streams_add(delta: f64) {
    if let Some(entry) = ensure_entry(
        "conduit_grpc_streams_active",
        "Current number of active gRPC RPC streams in execution",
        MetricKind::Gauge,
    ) {
        let _ = entry.record_scalar_add(delta, None);
    }
}

pub(crate) fn record_grpc_rpc(service: &str, method: &str, status: &str, duration_secs: f64) {
    let req_labels = vec![
        ("service".to_string(), service.to_string()),
        ("method".to_string(), method.to_string()),
        ("status".to_string(), status.to_string()),
    ];
    if let Some(entry) = ensure_entry(
        "conduit_grpc_requests_total",
        "Total gRPC RPCs processed",
        MetricKind::Counter,
    ) {
        let _ = entry.record_scalar_add(1.0, Some(&req_labels));
    }
    if duration_secs.is_finite()
        && duration_secs >= 0.0
        && let Some(entry) = ensure_entry(
            "conduit_grpc_request_duration_seconds",
            "gRPC RPC latency in seconds",
            MetricKind::Histogram {
                buckets: DEFAULT_HTTP_BUCKETS.to_vec(),
            },
        )
    {
        let hist_labels = vec![
            ("service".to_string(), service.to_string()),
            ("method".to_string(), method.to_string()),
        ];
        let _ = entry.record_histogram(duration_secs, Some(&hist_labels));
    }
}

pub(crate) fn grpc_shutdown_unfinished_add(count: usize) {
    if count > 0
        && let Some(entry) = ensure_entry(
            "conduit_grpc_shutdown_workers_unfinished_total",
            "gRPC workers still active at the shutdown deadline",
            MetricKind::Counter,
        )
    {
        let _ = entry.record_scalar_add(count as f64, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_and_label_validation_and_escaping() {
        assert!(validate_metric_name("http_requests_total").is_ok());
        assert!(validate_metric_name("_private0").is_ok());
        assert!(validate_metric_name("").is_err());
        assert!(validate_metric_name("123bad").is_err());
        assert!(validate_metric_name("bad-name").is_err());

        assert!(validate_label_name("method", false).is_ok());
        assert!(validate_label_name("__reserved", false).is_err());
        assert!(validate_label_name("le", false).is_ok());
        assert!(validate_label_name("le", true).is_err());
        assert!(validate_label_name("bad-label", false).is_err());

        assert!(validate_buckets(&[0.1, 0.5, 1.0]).is_ok());
        assert!(validate_buckets(&[]).is_err());
        assert!(validate_buckets(&[0.5, 0.5]).is_err());
        assert!(validate_buckets(&[f64::NAN]).is_err());
        assert!(validate_buckets(&[f64::INFINITY]).is_err());
    }

    #[test]
    fn registry_counter_gauge_histogram_and_prometheus_format() {
        let mut reg = MetricsRegistry::new();
        let c = reg.register_counter("jobs_total", "Total \"jobs\" \\ line1\nline2").unwrap();
        let c2 = reg.register_counter("jobs_total", "Ignored").unwrap();
        assert_eq!(c, c2);
        assert!(reg.register_gauge("jobs_total", "conflict").is_err());

        let labels = vec![
            ("b".to_string(), "val\"1\nnext\\".to_string()),
            ("a".to_string(), "ok".to_string()),
        ];
        reg.counter_add(c, 2.0, Some(&labels)).unwrap();
        reg.counter_add(c, 3.0, Some(&labels)).unwrap();
        assert!(reg.counter_add(c, -1.0, None).is_err());

        let g = reg.register_gauge("queue_depth", "Queue depth").unwrap();
        reg.gauge_set(g, 10.0, None).unwrap();
        reg.gauge_add(g, -2.5, None).unwrap();

        let h = reg
            .register_histogram("lat_seconds", "Latency", vec![0.1, 0.5, 1.0])
            .unwrap();
        let h_lbls = vec![("route".to_string(), "/ok".to_string())];
        reg.histogram_observe(h, 0.05, Some(&h_lbls)).unwrap();
        reg.histogram_observe(h, 0.4, Some(&h_lbls)).unwrap();
        reg.histogram_observe(h, 2.0, Some(&h_lbls)).unwrap();

        let rendered = reg.render_prometheus();
        assert!(rendered.contains("# HELP jobs_total Total \"jobs\" \\\\ line1\\nline2\n"));
        assert!(rendered.contains("# TYPE jobs_total counter\n"));
        assert!(rendered.contains("jobs_total{a=\"ok\",b=\"val\\\"1\\nnext\\\\\"} 5\n"));
        assert!(rendered.contains("# TYPE queue_depth gauge\nqueue_depth 7.5\n"));
        assert!(rendered.contains("lat_seconds_bucket{route=\"/ok\",le=\"0.1\"} 1\n"));
        assert!(rendered.contains("lat_seconds_bucket{route=\"/ok\",le=\"0.5\"} 2\n"));
        assert!(rendered.contains("lat_seconds_bucket{route=\"/ok\",le=\"1\"} 2\n"));
        assert!(rendered.contains("lat_seconds_bucket{route=\"/ok\",le=\"+Inf\"} 3\n"));
        assert!(rendered.contains("lat_seconds_sum{route=\"/ok\"} 2.45\n"));
        assert!(rendered.contains("lat_seconds_count{route=\"/ok\"} 3\n"));
    }

    #[test]
    fn concurrent_updates_and_cardinality_cap() {
        let mut reg_mut = MetricsRegistry::new();
        let cid = reg_mut.register_counter("par_hits", "Parallel").unwrap();
        let hid = reg_mut
            .register_histogram("par_hist", "Hist", vec![1.0, 5.0])
            .unwrap();
        let shared = Arc::new(reg_mut);

        std::thread::scope(|scope| {
            for _ in 0..8 {
                let s = Arc::clone(&shared);
                scope.spawn(move || {
                    for _ in 0..250 {
                        s.counter_add(cid, 1.0, None).unwrap();
                        s.histogram_observe(hid, 2.0, None).unwrap();
                    }
                });
            }
        });

        let txt = shared.render_prometheus();
        assert!(txt.contains("par_hits 2000\n"), "{txt}");
        assert!(txt.contains("par_hist_count 2000\n"), "{txt}");
        assert!(txt.contains("par_hist_sum 4000\n"), "{txt}");

        for i in 0..MAX_SERIES_PER_METRIC {
            shared
                .counter_add(cid, 1.0, Some(&[("k".to_string(), i.to_string())]))
                .unwrap();
        }
        let overflow = shared.counter_add(
            cid,
            1.0,
            Some(&[("k".to_string(), "overflow".to_string())]),
        );
        assert_eq!(overflow.unwrap_err().0, "cardinality_limit");
    }
}
