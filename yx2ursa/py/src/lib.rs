use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::PyDict,
};
use std::panic::catch_unwind;
use yx2ursa_core::{Limits, Options};

#[pyfunction]
#[pyo3(signature = (source, relaxed_re=false, limits=None, *, filesize=true, near=None))]
fn translate<'py>(
    py: Python<'py>,
    source: &str,
    relaxed_re: bool,
    limits: Option<&Bound<'py, PyDict>>,
    filesize: bool,
    near: Option<usize>,
) -> PyResult<Bound<'py, PyDict>> {
    let mut opts = Options {
        relaxed_re,
        explain: true,
        limits: Limits::default(),
        filesize,
        near,
    };
    if let Some(dict) = limits {
        for (key, value) in dict.iter() {
            let key: String = key.extract()?;
            let field = match key.as_str() {
                "max_alt" => &mut opts.limits.max_alt,
                "max_set" => &mut opts.limits.max_set,
                "max_exp" => &mut opts.limits.max_exp,
                "stride" => &mut opts.limits.stride,
                "window" => &mut opts.limits.window,
                "max_rule_size" => &mut opts.limits.max_rule_size,
                _ => return Err(PyValueError::new_err(format!("unknown limit {key}"))),
            };
            *field = value.extract()?;
        }
    }
    let json = py.detach(|| {
        catch_unwind(|| {
            #[cfg(test)]
            if source == "<test panic>" {
                panic!("test panic");
            }
            yx2ursa_core::translate(source.as_bytes(), &opts).to_string()
        })
        .map_err(|_| PyRuntimeError::new_err("YARA query translator panicked"))
    })?;
    Ok(py
        .import("json")?
        .call_method1("loads", (json,))?
        .cast_into()?)
}

/// Per rule, None when YARA-X can answer it from a file's stored module
/// output, first `header` bytes and length, else why not.
#[pyfunction]
fn metadata_only<'py>(py: Python<'py>, source: &str, header: u64) -> PyResult<Bound<'py, PyDict>> {
    let json = py.detach(|| {
        catch_unwind(|| yx2ursa_core::metadata_only(source.as_bytes(), header).to_string())
            .map_err(|_| PyRuntimeError::new_err("YARA rule metadata check panicked"))
    })?;
    Ok(py
        .import("json")?
        .call_method1("loads", (json,))?
        .cast_into()?)
}

#[pymodule]
fn yx2ursa(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("PARSER_VERSION", yx2ursa_core::PARSER_VERSION)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("NEAR_SPAN", yx2ursa_core::NEAR_SPAN)?;
    // Changes with every change to the translator's source, see build.rs.
    m.add("BUILD_ID", env!("YX2URSA_BUILD_ID"))?;
    m.add_function(wrap_pyfunction!(translate, m)?)?;
    m.add_function(wrap_pyfunction!(metadata_only, m)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_is_a_python_exception_and_interpreter_survives() {
        Python::initialize();
        Python::attach(|py| {
            let module = PyModule::new(py, "yx2ursa").unwrap();
            yx2ursa(&module).unwrap();
            let translate = module.getattr("translate").unwrap();
            let err = translate.call1(("<test panic>",)).unwrap_err();
            assert!(err.is_instance_of::<PyRuntimeError>(py));
            assert_eq!(
                translate
                    .call1(("rule ok { condition: true }",))
                    .unwrap()
                    .get_item("combined")
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "{}"
            );
        });
    }
}
