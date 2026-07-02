# Build the demo challenge binary
demo: src/demo.c
	gcc -fno-stack-protector -no-pie -o demo src/demo.c

clean:
	rm -f demo
	rm -rf pwn_challenge_demo
