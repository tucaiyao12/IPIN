ENTRY(_start_c)
MEMORY {
  RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 4M
}
SECTIONS {
  .text : { KEEP(*(.text._start)) *(.text*) *(.rodata*) } > RAM
  .data : { _sdata = .; *(.sdata*) *(.data*) _edata = .; } > RAM
  _sidata = LOADADDR(.data);
  __global_pointer$ = _sdata + 0x800;
  .bss : { _sbss = .; *(.sbss*) *(.bss*) *(COMMON) _ebss = .; } > RAM
  _stack_bottom = _ebss;
  _stack_top = _ebss + 64K;
}
