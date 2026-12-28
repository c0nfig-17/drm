/* Binario de ejemplo "víctima": simula un pequeño agente.
 * Tiene una cadena-secreto reconocible y lógica propietaria ficticia, para
 * comprobar que tras proteger el binario ya no aparecen en claro. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *SECRET_BANNER =
    "ACME-FleetAgent v3.1 — algoritmo propietario CONFIDENCIAL";

static unsigned long propietary_transform(unsigned long x) {
    /* lógica "valiosa" de ejemplo */
    for (int i = 0; i < 8; i++)
        x = (x * 6364136223846793005UL + 1442695040888963407UL) ^ (x >> 29);
    return x;
}

int main(int argc, char **argv) {
    printf("%s\n", SECRET_BANNER);
    printf("argc=%d", argc);
    for (int i = 0; i < argc; i++) printf(" argv[%d]=%s", i, argv[i]);
    printf("\n");

    unsigned long seed = 0x1234567;
    if (argc > 1) seed = strtoul(argv[1], NULL, 0);
    printf("resultado = 0x%lx\n", propietary_transform(seed));
    return 0;
}
