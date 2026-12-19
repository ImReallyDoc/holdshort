import runpy
import sys

sys.argv[0] = "holdshort"
runpy.run_module("holdshort", run_name="__main__", alter_sys=True)
