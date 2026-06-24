obj-m += gentoo_bunny.o

all:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean

compile_commands.json: all
	python3 /usr/lib/modules/$(shell uname -r)/build/scripts/clang-tools/gen_compile_commands.py
