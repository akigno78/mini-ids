/*
 * main.c - ETAPE 3 : assemblage + affichage (a faire a deux)
 * Usage : ./mini-ids <fichier_de_log>
 */
#include <stdio.h>
#include "ids.h"

#define RED     "\033[1;31m"
#define YELLOW  "\033[1;33m"
#define CYAN    "\033[1;36m"
#define RESET   "\033[0m"

/* Tableaux statiques : evite les malloc pour un premier jet. */
static LogEntry entries[MAX_ENTRIES];
static Alert    alerts[MAX_ALERTS];

void print_report(const Alert *a, int n_alerts, int n_entries)
{
    printf("=== Mini-IDS : rapport ===\n");
    printf("Evenements analyses : %d\n", n_entries);
    printf("Alertes             : %d\n\n", n_alerts);

    for (int i = 0; i < n_alerts; i++) {
        const char *color = CYAN, *label = "INFO";
        if (a[i].sev == SEV_WARNING)  { color = YELLOW; label = "WARNING";  }
        if (a[i].sev == SEV_CRITICAL) { color = RED;    label = "CRITICAL"; }
        printf("%s[%-8s]%s %-16s %s\n", color, label, RESET, a[i].ip, a[i].message);
    }

    if (n_alerts == 0)
        printf("Rien de suspect.\n");
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <fichier_de_log>\n", argv[0]);
        return 1;
    }

    int n = parse_log_file(argv[1], entries, MAX_ENTRIES);
    if (n < 0) return 1;

    int n_alerts = analyze_entries(entries, n, alerts, MAX_ALERTS);
    print_report(alerts, n_alerts, n);

    return n_alerts > 0 ? 2 : 0;   /* code de retour != 0 si alertes */
}
