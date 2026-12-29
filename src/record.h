#ifndef BL_RECORD_H
#define BL_RECORD_H
#include "trace.h"
typedef struct {
    char **argv;
    const char *input;    /* file for stdin, or NULL to inherit */
    const char *from;     /* symbol or address to start at; "entry"; NULL for main */
    u32 max_steps;
    bool aslr, taint_env, taint_argv, taint_files, quiet;
} RecordOpts;
void record(Trace *t, const RecordOpts *o);
#endif
