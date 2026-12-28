/* Ejecución del payload PE ya descifrado. */
#ifndef DRMF_WIN_EXEC_H
#define DRMF_WIN_EXEC_H
#include <stddef.h>

enum {
    WRUN_TEMPFILE = 0,          /* fichero temporal + CreateProcess (fiable)   */
    WRUN_MEMORY = 1,            /* mapeo manual en memoria (sin disco)         */
    WRUN_MEMORY_THEN_TEMP = 2   /* intenta memoria; si el montaje falla, temp  */
};

/* Ejecuta el PE contenido en image[len]. Devuelve el código de salida del
 * payload (o un negativo si no se pudo lanzar). Si used_memory != NULL, indica
 * 1/0 según la vía usada. */
int drmf_run_pe(const unsigned char *image, size_t len, int mode, int *used_memory);

#endif
