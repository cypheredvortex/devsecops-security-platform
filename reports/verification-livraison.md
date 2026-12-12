# Vérification de livraison du 12 décembre 2026

Le commit `da4eda14ae6c` a été vérifié avec Docker Desktop et K3s v1.34.9+k3s1 dans Ubuntu sous WSL2, ainsi que
sur GitHub Actions. Les rapports historiques du laboratoire Ubuntu sont conservés dans les autres dossiers de `reports/`.

| Exigence | Résultat |
| --- | --- |
| Lancement `python main.py` | HTTP 200 sur `127.0.0.1:8091` sous Windows. Navigation, filtres et mise en page vérifiés avec Chrome. |
| Tests automatisés | 48 réussis (22 application et console, 26 portes de sécurité). |
| Contrôles des scanners | Semgrep 10 constats sur son contrôle, Gitleaks 2 secrets fictifs, pip-audit 22 constats, Trivy 11 résultats CVE et 6 défauts Dockerfile. |
| Porte 1 sur le code livré | `PASS`, couverture stricte, 0 blocage et 4 avertissements de configuration documentés. Gitleaks n'a signalé aucun secret dans l'arbre ni dans l'historique analysé. |
| Porte 2 sur l'image livrée | `PASS`, couverture stricte pour les paquets système et Python, 0 résultat bloquant et 0 exception. Une image Debian de contrôle a été bloquée pendant l'audit. |
| CI/CD locale | `git push` vers un dépôt local, huit étapes réussies jusqu'au déploiement. Le registre et K3s ont utilisé l'empreinte `sha256:4e2f0597e8318d322bb7e2c7ed3673d4e7a15e1b2dd6358edcdb9858681d3b18`. |
| GitHub Actions | Les trois jobs ont réussi dans l'[exécution 48977514673](https://github.com/cypheredvortex/devsecops-security-platform/actions/runs/48977514673). |
| Audit CIS | Profil `k3s-cis-1.11`. Le résultat initial était 64 réussites, 3 échecs et 51 avertissements. Le résultat après durcissement a été reproduit, avec 77 réussites, 1 échec et 40 avertissements. L'échec restant concerne etcd, absent de ce cluster SQLite. |
| Contrôles Kubernetes | 20/20 réussis sur l'image livrée, dont l'API, les NetworkPolicies, l'admission et RBAC. |
| Détection Falco | Les sept règles ont déclenché une alerte avec Falco 0.45.2 et la sonde eBPF. Les 17 alertes ont été attribuées au pod déployé. Le contrôle avec 30 requêtes normales, les sondes et 15 secondes d'inactivité a produit zéro alerte. |

Les constats de configuration encore ouverts et les limites du profil sont détaillés dans le [rapport de
durcissement](../docs/KUBERNETES_HARDENING.md). Les [rapports CIS d'origine](cis-audit/comparison.md) documentent
le passage avant/après.

Sur la machine WSL2, Docker Desktop appliquait une politique nftables `FORWARD DROP`, tandis que K3s appliquait
ses NetworkPolicies avec iptables legacy. Deux tests échouaient sur le trafic autorisé. Le contrôle a été rejoué
avec une règle temporaire limitée au trafic `cni0` entre pods du sous-réseau K3s. Les tests ont alors confirmé que
le client autorisé pouvait se connecter et que le client non autorisé et la sortie du pod restaient bloqués.
La règle temporaire a été retirée après le test. Le guide recommande une machine Ubuntu dédiée pour le laboratoire.
