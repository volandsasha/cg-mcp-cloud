"""Fixed WASI Python guest; no host execution of model-generated code."""
import hashlib,sys,os
if os.name!='nt': import resource
from pathlib import Path
import wasmtime as w

EXPECTED='e5dc5a398b07b54ea8fdb503bf68fb583d533f10ec3f930963e02b9505f7a763'
def main():
    if len(sys.argv)!=6: return 125
    wasm,source,script,out,err=map(Path,sys.argv[1:])
    if not source.is_dir() or source.is_symlink() or script.stat().st_size>160000: return 125
    blob=wasm.read_bytes()
    if hashlib.sha256(blob).hexdigest()!=EXPECTED:
        print('ERROR WASI runtime integrity check failed',file=sys.stderr); return 125
    if os.name!='nt': resource.setrlimit(resource.RLIMIT_CPU,(45,50))
    c=w.Config();c.consume_fuel=True;c.wasm_threads=False
    engine=w.Engine(c); module=w.Module(engine,blob)
    store=w.Store(engine)
    store.set_limits(memory_size=256*1024**2,instances=2,memories=2,tables=4)
    store.set_fuel(2_000_000_000)
    cfg=w.WasiConfig()
    cfg.argv=['python','-I','-B','-c',script.read_text(encoding='utf-8')]
    cfg.preopen_dir(str(source.resolve()),'/input',False)
    cfg.stdout_file=str(out);cfg.stderr_file=str(err)
    # No inherited environment, host directory, sockets or additional imports.
    store.set_wasi(cfg)
    linker=w.Linker(engine);linker.define_wasi()
    try:
        instance=linker.instantiate(store,module)
        # Wasmtime creates its JIT memory-backed file during instantiation.
        # Apply the guest output-file limit after loading trusted fixed runtime,
        # before invoking its entry point with model-generated code.
        if os.name!='nt': resource.setrlimit(resource.RLIMIT_FSIZE,(4*1024**2,4*1024**2))
        instance.exports(store)['_start'](store)
        return 0
    except w.ExitTrap as e: return int(e.code)
    except w.Trap as e:
        print('ERROR WASI execution trapped: '+str(e).splitlines()[-1][:300],file=sys.stderr)
        return 124
if __name__=='__main__': raise SystemExit(main())
