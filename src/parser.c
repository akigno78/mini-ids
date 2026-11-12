/*
 * parser.c - ETAPE 1 : le "Lecteur"
 * Ouvre le log, lit ligne par ligne, remplit des LogEntry.
 *
 * Formats a reconnaitre (auth.log / sshd) :
 *   Nov 12 08:05:02 srv sshd[2001]: Failed password for root from 203.0.113.45 port 40001 ssh2
 *   Nov 12 08:10:00 srv sshd[3001]: Failed password for invalid user admin from 198.51.100.7 port 41000 ssh2
 *   Nov 12 08:00:01 srv sshd[1001]: Accepted password for alice from 192.168.1.10 port 51000 ssh2
 */
#include <stdio.h>
#include <string.h>
#include "ids.h"

int parse_line(const char *line, int line_no, LogEntry *out)
{
    /* TODO (Lecteur) :
     *  1. copier les 15 premiers caracteres dans out->timestamp
     *  2. chercher "Failed password" / "Accepted" avec strstr()
     *  3. detecter "invalid user" => EVT_LOGIN_INVALID
     *  4. extraire le user (apres "for " ou "invalid user ") et l'IP (apres "from ")
     *     -> sscanf ou strtok, au choix
     *  5. retourner 1 si la ligne est utile, 0 sinon
     */
    (void)line; (void)line_no; (void)out;
    return 0;
}

int parse_log_file(const char *path, LogEntry *entries, int max)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return -1;
    }

    char line[MAX_LINE_LEN];
    int count = 0, line_no = 0;

    while (fgets(line, sizeof line, f) && count < max) {
        line_no++;
        if (parse_line(line, line_no, &entries[count]))
            count++;
    }

    fclose(f);
    return count;
}
