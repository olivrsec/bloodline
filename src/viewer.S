/* The viewer, embedded as is. */
    .section .rodata
    .global viewer_start, viewer_end
viewer_start:
    .incbin VIEWER
viewer_end:
    .byte 0
    .section .note.GNU-stack,"",@progbits
