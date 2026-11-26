#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct {
    uint32_t hash;
    const char *name;
} known[] = {
    {0x0753A4FC, "LoadLibraryExA"},
    {0x7946C61B, "VirtualProtect"},
    {0x7C0DFCAA, "GetProcAddress"},
    {0x91AFCA54, "VirtualAlloc"},
    {0xD3324904, "GetModuleHandleA"},
    {0xEC0E4E8E, "LoadLibraryA"},
};

struct output {
    bool json;
    bool found;
};

static bool symbol_char(unsigned char c)
{
    return isalnum(c) || c == '_' || c == '.';
}

static const char *hex_operand(const char *start, uint32_t *hash)
{
    bool negative = *start == '-';
    const char *p = start + negative;
    if (!isdigit((unsigned char)*p))
        return NULL;

    bool prefixed = p[0] == '0' && (p[1] == 'x' || p[1] == 'X');
    const char *digits = p + (prefixed ? 2 : 0);
    p = digits;
    while (isxdigit((unsigned char)*p))
        ++p;

    // MASM can add a leading zero before A-F.
    size_t width = (size_t)(p - digits);
    if (width == 0 || width > (prefixed ? 8u : 9u))
        return NULL;
    if (!prefixed) {
        if (*p != 'h' && *p != 'H')
            return NULL;
        ++p;
    }
    if (symbol_char((unsigned char)*p))
        return NULL;

    unsigned long long magnitude = strtoull(digits, NULL, 16);
    if (magnitude > (negative ? 0x80000000u : UINT32_MAX))
        return NULL;

    // Keep the 32-bit form of signed operands.
    *hash = (uint32_t)(negative ? -magnitude : magnitude);
    return p;
}

static const char *lookup(uint32_t hash)
{
    for (size_t i = 0; i < sizeof known / sizeof known[0]; ++i) {
        if (known[i].hash == hash)
            return known[i].name;
    }
    return NULL;
}

static void scan_line(const char *line, size_t number, struct output *out)
{
    size_t column = 1;
    const char *p = line;
    while (*p && *p != ';' && *p != '#' && !(p[0] == '/' && p[1] == '/')) {
        uint32_t hash;
        const char *end = NULL;

        // Skip numbers embedded in labels.
        if (p == line || (p[-1] != '-' && !symbol_char((unsigned char)p[-1])))
            end = hex_operand(p, &hash);

        if (!end) {
            // UTF-8 continuation bytes share the previous column.
            if (((unsigned char)*p & 0xc0u) != 0x80u)
                ++column;
            ++p;
            continue;
        }

        const char *name = lookup(hash);
        if (name) {
            if (out->json) {
                printf("%s\n  {\"line\": %zu, \"column\": %zu, \"literal\": \"%.*s\", "
                       "\"hash\": \"0x%08" PRIX32 "\", \"candidate\": \"kernel32.dll!%s\"}",
                       out->found ? "," : "", number, column, (int)(end - p), p, hash, name);
            } else {
                printf("%zu:%zu  0x%08" PRIX32 "  candidate: kernel32.dll!%s\n",
                       number, column, hash, name);
            }
            out->found = true;
        }

        column += (size_t)(end - p);
        p = end;
    }
}

static void usage(FILE *stream, const char *program)
{
    fprintf(stream, "usage: %s [--json] LISTING\nUse - to read from stdin.\n", program);
}

int main(int argc, char **argv)
{
    struct output out = {0};
    bool options = true;
    const char *path = NULL;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (options && strcmp(arg, "--") == 0) {
            options = false;
        } else if (options && strcmp(arg, "--json") == 0) {
            out.json = true;
        } else if (options && (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)) {
            usage(stdout, argv[0]);
            return 0;
        } else if (!path && (!options || arg[0] != '-' || arg[1] == '\0')) {
            path = arg;
        } else {
            usage(stderr, argv[0]);
            return 2;
        }
    }
    if (!path) {
        usage(stderr, argv[0]);
        return 2;
    }

    FILE *input = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
    if (!input) {
        perror(path);
        return 2;
    }

    char *line = NULL;
    size_t capacity = 0;
    size_t number = 0;
    if (out.json)
        putchar('[');
    while (getline(&line, &capacity, input) >= 0) {
        ++number;
        // Drop the BOM in a UTF-8 export.
        const char *text = line;
        if (number == 1 && strncmp(line, "\xef\xbb\xbf", 3) == 0)
            text += 3;
        scan_line(text, number, &out);
    }
    int status = 0;
    if (ferror(input) || !feof(input)) {
        perror(input == stdin ? "stdin" : path);
        status = 2;
    }
    free(line);
    if (input != stdin)
        fclose(input);

    if (out.json)
        puts(out.found ? "\n]" : "]");
    else if (!out.found)
        puts("No known ROR13 hash candidates found.");
    if (fflush(stdout) == EOF || ferror(stdout)) {
        perror("stdout");
        status = 2;
    }
    return status;
}
