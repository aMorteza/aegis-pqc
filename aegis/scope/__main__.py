import sys

from . import load, render_markdown

sys.stdout.write(render_markdown(load(sys.argv[1] if len(sys.argv) > 1 else None)))
