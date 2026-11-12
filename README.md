# Mini-IDS

Detecteur d'intrusions en C : analyse un fichier de logs SSH (`auth.log`) et affiche des alertes.

## Structure

```
mini-ids/
├── include/ids.h        # contrat commun (structs + prototypes)
├── src/parser.c         # Etape 1 - Lecteur
├── src/detector.c       # Etape 2 - Detective
├── src/main.c           # Etape 3 - affichage (commun)
├── logs/auth_demo.log   # faux log pour la demo
└── Makefile
```

## Utilisation

```
make          # compile
make demo     # lance sur logs/auth_demo.log
make clean
```

## Repartition

| Qui | Fichier | Mission |
|-----|---------|---------|
| Lecteur | `parser.c` | `parse_line()` : extraire IP, user, type d'evenement |
| Detective | `detector.c` | `analyze_entries()` : regles R1 a R4 |
| Les deux | `main.c`, Makefile, demo | rapport, couleurs, tests |

## Resultat attendu sur le log de demo

- `203.0.113.45` : 12 echecs sur root -> CRITICAL (brute-force)
- `198.51.100.7` : 3 users inexistants -> WARNING (scan)
- `45.67.89.10`  : 6 echecs puis succes sur root -> CRITICAL (compromission)
- `192.168.1.10` : 3 echecs puis succes -> normal (faute de frappe), pas d'alerte

## Git

```
git init && git add . && git commit -m "Base du projet"
git branch -M main && git remote add origin <url> && git push -u origin main
```
Convention : une branche par personne (`lecteur`, `detective`), merge sur `main`.
