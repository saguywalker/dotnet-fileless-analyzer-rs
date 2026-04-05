use clr_profiler::ffi::{FunctionID, ModuleID, COR_PRF_MONITOR, HRESULT};
use clr_profiler::{
    register, ClrProfiler, CorProfilerCallback, CorProfilerCallback2, CorProfilerCallback3,
    CorProfilerCallback4, CorProfilerCallback5, CorProfilerCallback6, CorProfilerCallback7,
    CorProfilerCallback8, CorProfilerCallback9, CorProfilerInfo, MetadataImport,
    MetadataImportTrait, ProfilerInfo,
};
use uuid::Uuid;

#[derive(Clone)]
struct FilelessAnalyzer {
    clsid: Uuid,
    info: Option<ProfilerInfo>,
}

impl ClrProfiler for FilelessAnalyzer {
    fn new() -> Self {
        FilelessAnalyzer {
            clsid: Uuid::parse_str("F0000000-0000-0000-0000-000000000001").unwrap(),
            info: None,
        }
    }
    fn clsid(&self) -> &Uuid {
        &self.clsid
    }
}

impl CorProfilerCallback for FilelessAnalyzer {
    fn initialize(&mut self, info: ProfilerInfo) -> Result<(), HRESULT> {
        println!("[!] Analyzer Initialized!");

        // Monitor module loads and JIT compilation
        let mask = COR_PRF_MONITOR::COR_PRF_MONITOR_MODULE_LOADS
            | COR_PRF_MONITOR::COR_PRF_MONITOR_JIT_COMPILATION;

        info.set_event_mask(mask)?;
        self.info = Some(info);
        Ok(())
    }

    fn module_load_finished(
        &mut self,
        module_id: ModuleID,
        _hr_status: HRESULT,
    ) -> Result<(), HRESULT> {
        if let Some(info) = &self.info {
            match info.get_module_info(module_id) {
                Ok(module_info) => {
                    let name = module_info.file_name;
                    if name.is_empty() {
                        println!(
                            "[ALARM] In-memory module loaded! Module ID: {:?}",
                            module_id
                        );
                    } else {
                        println!("[+] Module loaded: {}", name);
                    }
                }
                Err(e) => {
                    println!("[?] Error getting module info for {:?}: {:?}", module_id, e);
                }
            }
        }
        Ok(())
    }

    fn jit_compilation_started(
        &mut self,
        function_id: FunctionID,
        _is_safe_to_block: bool,
    ) -> Result<(), HRESULT> {
        if let Some(info) = &self.info {
            if let Ok(method_info) = info.get_token_and_metadata_from_function(function_id) {
                let metadata_import_ptr = method_info.metadata_import;
                let token = method_info.token;

                let metadata_import = MetadataImport::new(metadata_import_ptr);
                if let Ok(props) = metadata_import.get_method_props(token) {
                    let method_name = props.name;
                    // Log all JITed methods for now
                    println!("[*] JIT Compiling: {}", method_name);

                    // Suspicious keywords often used in fileless malware
                    let suspicious = [
                        "Invoke",
                        "Load",
                        "VirtualAlloc",
                        "WriteProcessMemory",
                        "CreateRemoteThread",
                    ];
                    for s in suspicious {
                        if method_name.contains(s) {
                            println!("[ALARM] Suspicious method JITed: {}", method_name);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl CorProfilerCallback2 for FilelessAnalyzer {}
impl CorProfilerCallback3 for FilelessAnalyzer {}
impl CorProfilerCallback4 for FilelessAnalyzer {}
impl CorProfilerCallback5 for FilelessAnalyzer {}
impl CorProfilerCallback6 for FilelessAnalyzer {}
impl CorProfilerCallback7 for FilelessAnalyzer {}
impl CorProfilerCallback8 for FilelessAnalyzer {}
impl CorProfilerCallback9 for FilelessAnalyzer {}

// Register the profiler
register!(FilelessAnalyzer);
