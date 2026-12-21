"""tools/utm_diff.py: the GPS / UTM x86-oracle diff helpers.  The implementation is zymatik's tools/x86_oracle/utm_diff.py (it needs
its sibling oracle modules); this module loads it from the bundled zymatik (third_party/zymatik) or from ZYM_ROOT, so
`import utm_diff` works from mc7vm's tools, tests and examples."""
import os, sys, importlib.util
_here = os.path.dirname(os.path.abspath(__file__))
_zym = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(_here, '..', 'third_party', 'zymatik'))
_dir = os.path.join(_zym, 'tools', 'x86_oracle')
for p in (_dir, _zym):
    if p not in sys.path:
        sys.path.insert(0, p)
_spec = importlib.util.spec_from_file_location('_zymatik_utm_diff', os.path.join(_dir, 'utm_diff.py'))
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
globals().update({k: v for k, v in vars(_mod).items() if not k.startswith('__')})
