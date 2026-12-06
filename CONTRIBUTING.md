# Contributing

A useful first contribution is a synthetic fixture reproducing a checker behavior on your SDK and Java version. Run `python3 -B -m unittest -v test_preflight.py`, include expected versus actual exit code, and use `--public-summary` if you need to share a result. Never attach real APK/AAB files, signing material, private package names, verbose system logs or production data. Ask before sharing a suspected security issue publicly.

This project checks static files, not Play readiness. Please distinguish bundle configuration from generated APK alignment, and describe which evidence a requested check can and cannot establish.
