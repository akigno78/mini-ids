/*
 * detector.c - ETAPE 2 : le "Detective"
 * Recoit le tableau de LogEntry (deja propre) et applique les regles.
 *
 * Regles minimales :
 *   R1 Brute-force   : >= BRUTEFORCE_THRESHOLD echecs depuis une meme IP  -> CRITICAL
 *   R2 Scan d'users  : >= USERSCAN_THRESHOLD "invalid user" depuis une IP -> WARNING
 *   R3 Succes apres echecs : une IP qui reussit apres >= seuil echecs     -> CRITICAL (compromission !)
 *   R4 Tentative root: echec sur le compte "root"                         -> WARNING
 *
 * Indice : garde un petit tableau de compteurs par IP
 *   (struct { char ip[MAX_IP_LEN]; int fails; int invalid; } stats[256];)
 * et une fonction find_or_add(ip) pour retrouver / creer l'entree.
 */
#include <stdio.h>
#include <string.h>
#include "ids.h"

/* Petit utilitaire pour ajouter une alerte (utilisable par le Detective). */
static int add_alert(Alert *alerts, int n, int max,
                     Severity sev, const char *ip, const char *msg)
{
    if (n >= max) return n;
    alerts[n].sev = sev;
    snprintf(alerts[n].ip, sizeof alerts[n].ip, "%s", ip);
    snprintf(alerts[n].message, sizeof alerts[n].message, "%s", msg);
    return n + 1;
}

int analyze_entries(const LogEntry *entries, int n, Alert *alerts, int max_alerts)
{
    int n_alerts = 0;

    /* TODO (Detective) : parcourir entries[], compter par IP, appliquer R1..R4,
     * puis appeler add_alert(...) pour chaque detection. */
    (void)entries; (void)n; (void)add_alert; (void)max_alerts; (void)alerts;

    return n_alerts;
}
