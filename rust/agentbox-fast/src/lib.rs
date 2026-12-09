pub mod hasher;
pub mod redactor;

#[cfg(feature = "python")]
mod py_bindings {
    use crate::hasher::{workspace_hash_impl, CacheEntry};
    use crate::redactor::redact_builtins_impl;
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyDict;
    use regex::{Captures, Regex};
    use std::collections::{HashMap, HashSet};
    use std::path::Path;

    #[pyfunction]
    #[pyo3(signature = (root, ignore, max_file_bytes, now_ns, cache_in=None))]
    fn workspace_hash(
        py: Python<'_>,
        root: String,
        ignore: Vec<String>,
        max_file_bytes: u64,
        now_ns: i128,
        cache_in: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<(String, HashMap<String, CacheEntry>)> {
        let mut cache_map = HashMap::new();
        let has_cache = if let Some(d) = cache_in {
            for (k, v) in d.iter() {
                let path: String = k.extract()?;
                let entry: CacheEntry = v.extract()?;
                cache_map.insert(path, entry);
            }
            true
        } else {
            false
        };
        let ignore_set: HashSet<String> = ignore.into_iter().collect();
        let result = py.allow_threads(|| {
            workspace_hash_impl(
                Path::new(&root),
                &ignore_set,
                max_file_bytes,
                now_ns,
                if has_cache { Some(&cache_map) } else { None },
            )
        });
        Ok(result)
    }

    #[pyfunction]
    fn redact_builtins(py: Python<'_>, text: &str) -> (String, HashMap<String, usize>) {
        if text.len() > 4096 {
            let owned = text.to_owned();
            py.allow_threads(|| redact_builtins_impl(&owned))
        } else {
            redact_builtins_impl(text)
        }
    }

    #[pyclass]
    struct FastLiteralRegex {
        rx: Regex,
    }

    #[pymethods]
    impl FastLiteralRegex {
        #[new]
        fn new(pattern: &str) -> PyResult<Self> {
            let rx = Regex::new(pattern)
                .map_err(|e| PyValueError::new_err(format!("unsupported in Rust regex: {e}")))?;
            Ok(Self { rx })
        }

        fn subn(&self, repl: &str, text: &str) -> (String, usize) {
            let mut hits = 0usize;
            let out = self
                .rx
                .replace_all(text, |_caps: &Captures| {
                    hits += 1;
                    repl
                })
                .into_owned();
            (out, hits)
        }
    }

    #[pymodule]
    fn _agentbox_fast(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(workspace_hash, m)?)?;
        m.add_function(wrap_pyfunction!(redact_builtins, m)?)?;
        m.add_class::<FastLiteralRegex>()?;
        Ok(())
    }
}
