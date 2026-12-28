# DRM-Forge — tareas de conveniencia
PY ?= python3

.PHONY: help test test-win demo lib example panel doctor clean

help:
	@echo "DRM-Forge"
	@echo "  make test      batería de integración Linux (compila, empaqueta, ejecuta)"
	@echo "  make test-win  batería Windows (cross-compila, AEAD/hash/parsing, sin ejecutar PE)"
	@echo "  make demo      demo end-to-end (build-demo/)"
	@echo "  make lib       build directo de libdrmrt (config por defecto)"
	@echo "  make example   compila examples/hello.c -> build-demo/agente"
	@echo "  make panel     lanza el panel web local"
	@echo "  make doctor    comprueba la toolchain"
	@echo "  make clean     limpia artefactos"

test:
	$(PY) tests/run_tests.py

test-win:
	$(PY) tests/run_tests_win.py

demo:
	./examples/demo.sh

lib:
	$(MAKE) -C runtime

example:
	@mkdir -p build-demo
	gcc -O2 -o build-demo/agente examples/hello.c
	@echo "build-demo/agente listo"

panel:
	./drm panel

doctor:
	./drm doctor

clean:
	rm -rf build-demo build.drmlog.json
	$(MAKE) -C runtime clean 2>/dev/null || true
	find . -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
