use crate::native::metrics::{
    DEFAULT_HTTP_BUCKETS, LabelPairs, METRICS_COUNTER, METRICS_COUNTER_ADD, METRICS_COUNTER_INC,
    METRICS_GAUGE, METRICS_GAUGE_ADD, METRICS_GAUGE_DEC, METRICS_GAUGE_INC, METRICS_GAUGE_SET,
    METRICS_HISTOGRAM, METRICS_HISTOGRAM_OBSERVE, METRICS_RENDER, METRICS_RESET, MetricsErr,
    counter_add, gauge_add, gauge_set, histogram_observe, labels_from_ordered_map,
    make_metrics_error, make_metrics_handle, register_counter, register_gauge, register_histogram,
    render_prometheus, reset_all,
};
use crate::vm::exec_cold::err_msg;
use crate::vm::value::{
    ListStorage, Obj, SCHEMA_METRICS_COUNTER, SCHEMA_METRICS_GAUGE, SCHEMA_METRICS_HISTOGRAM,
};
use crate::vm::{RuntimeError, Vm};

impl Vm {
    fn extract_metric_id(&self, obj: &Obj, expected_schema: u32, label: &str) -> Result<u64, RuntimeError> {
        let Obj::Record(rec) = obj else {
            return Err(err_msg(&format!("Expected cdt.metrics.{}", label)));
        };
        if rec.schema_id != expected_schema {
            return Err(err_msg(&format!("Expected cdt.metrics.{}", label)));
        }
        Ok(rec.get_scalar(0))
    }

    fn extract_labels(
        &self,
        obj: &Obj,
        is_histogram: bool,
    ) -> Result<Result<Option<LabelPairs>, MetricsErr>, RuntimeError> {
        match obj {
            Obj::Empty => Ok(Ok(None)),
            Obj::Map(map) => Ok(labels_from_ordered_map(map.as_ref(), is_histogram)),
            _ => Err(err_msg("Expected Map<String, String> labels")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_metrics_op(
        &mut self,
        o_base: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        match aux {
            METRICS_COUNTER | METRICS_GAUGE => {
                let Obj::Record(packed) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected packed arguments in cdt.metrics"));
                };
                let Obj::Str(name) = packed.get_obj(0) else {
                    return Err(err_msg("Expected String metric name"));
                };
                let help = if packed.obj_len > 1 {
                    match packed.get_obj(1) {
                        Obj::Str(h) => h.as_str(),
                        _ => return Err(err_msg("Expected String metric help")),
                    }
                } else {
                    ""
                };
                let (res, schema) = if aux == METRICS_COUNTER {
                    (register_counter(name.as_str(), help), SCHEMA_METRICS_COUNTER)
                } else {
                    (register_gauge(name.as_str(), help), SCHEMA_METRICS_GAUGE)
                };
                self.objs[o_base + a as usize] = match res {
                    Ok(id) => make_metrics_handle(schema, id),
                    Err((kind, msg)) => make_metrics_error(&kind, msg),
                };
            }
            METRICS_HISTOGRAM => {
                let Obj::Record(packed) = &self.objs[o_base + b as usize] else {
                    return Err(err_msg("Expected packed arguments in metrics.histogram()"));
                };
                let Obj::Str(name) = packed.get_obj(0) else {
                    return Err(err_msg("Expected String metric name"));
                };
                let help = match packed.get_obj(1) {
                    Obj::Str(h) => h.as_str(),
                    Obj::Empty => "",
                    _ => return Err(err_msg("Expected String metric help")),
                };
                let buckets = if packed.obj_len > 2 {
                    match packed.get_obj(2) {
                        Obj::Empty => DEFAULT_HTTP_BUCKETS.to_vec(),
                        Obj::List(ListStorage::Float(vals)) => vals.to_vec(),
                        Obj::List(ListStorage::Int(vals)) => vals.iter().map(|&x| x as f64).collect(),
                        _ => return Err(err_msg("Expected [Float] buckets in metrics.histogram()")),
                    }
                } else {
                    DEFAULT_HTTP_BUCKETS.to_vec()
                };
                self.objs[o_base + a as usize] =
                    match register_histogram(name.as_str(), help, buckets) {
                        Ok(id) => make_metrics_handle(SCHEMA_METRICS_HISTOGRAM, id),
                        Err((kind, msg)) => make_metrics_error(&kind, msg),
                    };
            }
            METRICS_RENDER => {
                self.objs[o_base + a as usize] = Obj::str(render_prometheus());
            }
            METRICS_RESET => {
                reset_all();
            }
            METRICS_COUNTER_INC => {
                let id = self.extract_metric_id(&self.objs[o_base + b as usize], SCHEMA_METRICS_COUNTER, "Counter")?;
                let out = match self.extract_labels(&self.objs[o_base + c as usize], false)? {
                    Ok(lbls) => match counter_add(id, 1.0, lbls.as_deref()) {
                        Ok(()) => Obj::Empty,
                        Err((k, m)) => make_metrics_error(&k, m),
                    },
                    Err((k, m)) => make_metrics_error(&k, m),
                };
                self.objs[o_base + a as usize] = out;
            }
            METRICS_GAUGE_INC | METRICS_GAUGE_DEC => {
                let id = self.extract_metric_id(&self.objs[o_base + b as usize], SCHEMA_METRICS_GAUGE, "Gauge")?;
                let delta = if aux == METRICS_GAUGE_INC { 1.0 } else { -1.0 };
                let out = match self.extract_labels(&self.objs[o_base + c as usize], false)? {
                    Ok(lbls) => match gauge_add(id, delta, lbls.as_deref()) {
                        Ok(()) => Obj::Empty,
                        Err((k, m)) => make_metrics_error(&k, m),
                    },
                    Err((k, m)) => make_metrics_error(&k, m),
                };
                self.objs[o_base + a as usize] = out;
            }
            METRICS_COUNTER_ADD | METRICS_GAUGE_SET | METRICS_GAUGE_ADD | METRICS_HISTOGRAM_OBSERVE => {
                let (schema, name, is_hist) = match aux {
                    METRICS_COUNTER_ADD => (SCHEMA_METRICS_COUNTER, "Counter", false),
                    METRICS_HISTOGRAM_OBSERVE => (SCHEMA_METRICS_HISTOGRAM, "Histogram", true),
                    _ => (SCHEMA_METRICS_GAUGE, "Gauge", false),
                };
                let id = self.extract_metric_id(&self.objs[o_base + b as usize], schema, name)?;
                let Obj::Record(packed) = &self.objs[o_base + c as usize] else {
                    return Err(err_msg("Expected packed arguments in cdt.metrics method"));
                };
                let val = f64::from_bits(packed.get_scalar(0));
                let lbls_res = if packed.obj_len > 0 {
                    self.extract_labels(packed.get_obj(0), is_hist)?
                } else {
                    Ok(None)
                };
                let out = match lbls_res {
                    Ok(lbls) => {
                        let op_res = match aux {
                            METRICS_COUNTER_ADD => counter_add(id, val, lbls.as_deref()),
                            METRICS_GAUGE_SET => gauge_set(id, val, lbls.as_deref()),
                            METRICS_GAUGE_ADD => gauge_add(id, val, lbls.as_deref()),
                            METRICS_HISTOGRAM_OBSERVE => histogram_observe(id, val, lbls.as_deref()),
                            _ => unreachable!(),
                        };
                        match op_res {
                            Ok(()) => Obj::Empty,
                            Err((k, m)) => make_metrics_error(&k, m),
                        }
                    }
                    Err((k, m)) => make_metrics_error(&k, m),
                };
                self.objs[o_base + a as usize] = out;
            }
            _ => return Err(err_msg("Unknown metrics sub-op")),
        }
        Ok(())
    }
}
