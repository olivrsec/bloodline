#include "record.h"
#include "elf.h"
#include <getopt.h>
#include <unistd.h>

static const char usage[] =
    "usage: bloodline [options] [--] program [args...]\n"
    "\n"
    "Runs the program, records every instruction, and writes one HTML file in which\n"
    "you can move through time and trace any byte back to the input it came from.\n"
    "\n"
    "  -i FILE          use FILE as standard input\n"
    "  -o FILE          where to write the recording (default: PROGRAM.blood.html)\n"
    "  -n COUNT         stop after COUNT instructions (default: 2000000)\n"
    "  -f, --from WHERE start at a function, an address, or \"entry\" (default: main)\n"
    "      --files      follow bytes read from files too (outside /usr, /etc, ...)\n"
    "      --env        follow environment variables too\n"
    "      --no-args    do not follow command line arguments\n"
    "      --aslr       keep address randomisation on\n"
    "      --json FILE  write the findings as JSON (\"-\" for standard output)\n"
    "      --no-html    report only\n"
    "  -q               no report on the terminal\n"
    "  -h, --help       this text\n"
    "\n"
    "The report goes to standard error, so the program's own output stays usable.\n"
    "Exit status: 0, or 1 when something critical was found, or 2 on an error.\n";

int main(int argc, char **argv) {
    enum { FILES = 256, ENV, NOARGS, ASLR, JSON, NOHTML };
    static const struct option longs[] = {
        {"from", 1, 0, 'f'}, {"files", 0, 0, FILES}, {"env", 0, 0, ENV}, {"no-args", 0, 0, NOARGS},
        {"aslr", 0, 0, ASLR}, {"json", 1, 0, JSON}, {"no-html", 0, 0, NOHTML}, {"help", 0, 0, 'h'}, {0}};
    RecordOpts o = {.max_steps = 2000000, .taint_argv = true};
    const char *out = NULL, *json = NULL;
    bool html = true;
    for (int c; (c = getopt_long(argc, argv, "+i:o:n:f:qh", longs, NULL)) != -1;) switch (c) {
        case 'i': o.input = optarg; break;
        case 'o': out = optarg; break;
        case 'n': {
            char *end;
            unsigned long v = strtoul(optarg, &end, 0);
            if (*end || !v || v > 200000000) die("-n needs a number from 1 to 200000000");
            o.max_steps = (u32)v;
            break;
        }
        case 'f': o.from = optarg; break;
        case 'q': o.quiet = true; break;
        case FILES: o.taint_files = true; break;
        case ENV: o.taint_env = true; break;
        case NOARGS: o.taint_argv = false; break;
        case ASLR: o.aslr = true; break;
        case JSON: json = optarg; break;
        case NOHTML: html = false; break;
        case 'h': fputs(usage, stdout); return 0;
        default: fputs("try bloodline --help\n", stderr); return 2;
        }
    if (optind == argc) { fputs(usage, stderr); return 2; }
    o.argv = argv + optind;

    const char *bad = elf_unsupported_reason(argv[optind]);
    if (bad) die("%s: %s", argv[optind], bad);

    Trace *t = xcalloc(1, sizeof *t);
    taint_init(t);
    Buf cmd = {0};
    for (int i = optind; i < argc; i++) buf_printf(&cmd, "%s%.200s", i > optind ? " " : "", argv[i]);
    if (o.input) buf_printf(&cmd, " < %.200s", o.input);
    buf_put(&cmd, "", 1);
    t->cmdline = (char *)cmd.data;

    record(t, &o);

    char path[4200];
    if (!out) {
        const char *s = strrchr(t->program, '/');
        snprintf(path, sizeof path, "%s.blood.html", s ? s + 1 : t->program);
        out = path;
    }
    if (html) report_html(t, out);
    if (json) {
        Buf b = {0};
        report_json(t, &b);
        buf_str(&b, "}\n");
        FILE *f = strcmp(json, "-") ? fopen(json, "w") : stdout;
        if (!f) die("cannot write %s", json);
        fwrite(b.data, 1, b.len, f);
        if (f != stdout) fclose(f);
        free(b.data);
    }
    if (!o.quiet) {
        report_text(t, stderr, isatty(2) && !getenv("NO_COLOR"));
        if (html) fprintf(stderr, "\n  open %s\n", out);
    }
    for (size_t i = 0; i < t->findings.len; i++) if (t->findings.data[i].severity == 3) return 1;
    return 0;
}
