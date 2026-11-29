/* parser.c - Etape 1 : lecture du fichier de log */
#include <stdio.h>
#include <string.h>
#include "ids.h"

int parse_line(const char *line, int line_no, LogEntry *out)
{
    const char *pos;
    int failed = 0;
    int accepted = 0;
    int invalid = 0;

    if (strstr(line, "Failed password") != NULL)
        failed = 1;
    if (strstr(line, "Accepted") != NULL)
        accepted = 1;

    /* si c'est pas une connexion on s'en fiche */
    if (failed == 0 && accepted == 0)
        return 0;

    if (strstr(line, "invalid user") != NULL)
        invalid = 1;

    out->line_no = line_no;

    /* la date c'est les 15 premiers caracteres */
    strncpy(out->timestamp, line, 15);
    out->timestamp[15] = '\0';

    /* type de l'evenement */
    if (accepted)
        out->type = EVT_LOGIN_OK;
    else if (invalid)
        out->type = EVT_LOGIN_INVALID;
    else
        out->type = EVT_LOGIN_FAILED;

    /* le user : apres "invalid user " ou apres " for " */
    if (invalid) {
        pos = strstr(line, "invalid user ");
        pos = pos + 13;
    } else {
        pos = strstr(line, " for ");
        if (pos == NULL)
            return 0;
        pos = pos + 5;
    }
    if (sscanf(pos, "%31s", out->user) != 1)
        return 0;

    /* l'ip : apres " from " */
    pos = strstr(line, " from ");
    if (pos == NULL)
        return 0;
    pos = pos + 6;
    if (sscanf(pos, "%45s", out->ip) != 1)
        return 0;

    return 1;
}

int parse_log_file(const char *path, LogEntry *entries, int max)
{
    FILE *f = fopen(path, "r");
    char line[MAX_LINE_LEN];
    int count = 0;
    int line_no = 0;

    if (f == NULL) {
        perror(path);
        return -1;
    }

    while (fgets(line, sizeof(line), f) != NULL && count < max) {
        line_no++;
        if (parse_line(line, line_no, &entries[count]) == 1)
            count++;
    }

    fclose(f);
    return count;
}
