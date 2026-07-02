# pwntemplate — convenience targets
.PHONY: install deps demos example clean

install:            ## pip-install the package + external tools
	pip install -e .
	./scripts/install-deps.sh

deps:               ## install only the external tools (radare2, one_gadget, ...)
	./scripts/install-deps.sh

example:            ## build + analyze the bundled demo
	$(MAKE) -C examples
	pwntemplate ./examples/demo

demos:              ## render the VHS demo GIFs (needs `vhs` on PATH)
	@command -v vhs >/dev/null || { echo "install vhs: https://github.com/charmbracelet/vhs"; exit 1; }
	for t in docs/demos/*.tape; do vhs "$$t"; done

clean:              ## remove generated workdirs + build artifacts
	rm -rf pwn_challenge_* */pwn_challenge_* */*/pwn_challenge_* *.egg-info build dist
	$(MAKE) -C examples clean 2>/dev/null || true
