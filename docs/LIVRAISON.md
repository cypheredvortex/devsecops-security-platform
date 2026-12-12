# Livraison : guide de lecture pour le mentor

Ce document répond aux deux exigences de la **Catégorie 1 : Sécurité des conteneurs et DevSecOps** et dit où se
trouve chaque preuve. Les rapports de `reports/` sont les résultats réels des exécutions décrites dans
[TESTING.md](TESTING.md) ; le bilan complet, avec les écarts et les limites, est dans
[PROJECT_REPORT.md](PROJECT_REPORT.md).

## Lancer la démonstration

À la racine du dépôt avec Python 3.12 ou une version ultérieure :

```text
python main.py
```

Ouvrir [la console locale](http://127.0.0.1:8091/). Elle affiche les rapports archivés dès le premier chargement.
La première exécution installe les dépendances vérifiées par empreinte. Le laboratoire complet utilise une machine
Ubuntu dédiée avec les outils indiqués dans le [README](../README.md). Une fois la machine préparée, exécuter
`sudo python3 main.py --lab` pour auditer le cluster, appliquer le durcissement et lancer la chaîne stricte.

## Vérification de livraison

Vérification du 12 décembre 2026. Le [workflow GitHub Actions 48977514673](https://github.com/cypheredvortex/devsecops-security-platform/actions/runs/48977514673)
a validé les tests et les deux portes du commit `da4eda1`. Le même commit a passé les huit étapes du pipeline local
après un `git push` vers un dépôt nu. Les deux portes se sont exécutées en mode strict et K3s a démarré l'image
publiée par empreinte. Le [rapport de livraison](../reports/verification-livraison.md) détaille les résultats.

## 1. Exigence 1 : pipeline CI/CD sécurisé local qui bloque

> « Créer une chaîne de déploiement qui bloque automatiquement le code si une faille est détectée, si des secrets
> sont poussés en clair, ou si une image Docker contient des vulnérabilités connues. »

| Ce qui doit bloquer | Outil | Preuve |
|---|---|---|
| Failles dans le code (injection SQL, shell, `eval`, hachage faible…) | Semgrep, règles locales `security/semgrep/rules.yaml` | `reports/source-scanning/scanner-controls/semgrep.*` (10 résultats), `reports/source-scanning/rejected-commits/sast.log` |
| Secrets en clair (clés, mots de passe), y compris dans l'historique Git | Gitleaks (arbre de travail **et** historique complet) | `reports/source-scanning/rejected-commits/secret.log`, `gitleaks-history.*` |
| Dépendances vulnérables | Trivy (`vuln`) et pip-audit en mode dégradé | `reports/source-scanning/pip-audit-*`, `scanner-controls/pip-audit.*` |
| Image Docker vulnérable ou mal configurée | Trivy image + audit des paquets Python de l'image | `reports/image-scanning/trivy-image-*`, `rejected-image/gate.log` |
| Erreur d'un scanner (rapport absent, vide, illisible) | `scripts/gate.py`, échec fermé | `security/tests/test_gate.py` |

Les deux portes utilisent `scripts/gate.py`, qui rend `PASS`, `BLOCKED` ou `ERROR`. Les vulnérabilités détectées
dans l'image bloquent à toute sévérité. La publication exige les deux verdicts `PASS` avec une couverture complète.
La politique est dans
`security/policies/policy.json` et expliquée dans [SECURITY_POLICY.md](SECURITY_POLICY.md).

Chaîne locale : tests → analyse des sources → porte 1 → construction → analyse de l'image → porte 2 → registre
par empreinte (`@sha256:`) → déploiement. GitHub Actions exécute les mêmes étapes jusqu'à la porte 2.

Démonstrations attendues :

    scripts/demo-reject.sh /srv/lab/ci.git            # secret, code vulnérable, dépendance vulnérable : bloqués
    scripts/demo-reject-image.sh                      # image non conforme : bloquée, rien n'est publié

Un vrai défaut a été trouvé par la porte 1 : le compte de déploiement pouvait gérer les Services. Le droit a été
retiré (`reports/source-scanning/real-finding-KSV-0056-blocked.log`).

## 2. Exigence 2 : durcissement et audit d'un cluster Kubernetes local

> « Déployer un mini-cluster Kubernetes, l'auditer face aux recommandations du CIS Benchmark, et implémenter des
> règles de détection de comportement suspect en temps réel. »

| Élément demandé | Réalisation | Preuve |
|---|---|---|
| Mini-cluster Kubernetes | K3s v1.34.9 sur un hôte unique, espace `devsecops` | `reports/kubernetes/tests.log` (20/20) |
| Audit CIS Benchmark | kube-bench 0.17.0, profil `k3s-cis-1.11`, avant/après | `reports/cis-audit/before.*`, `after.*`, `comparison.md` |
| Amélioration mesurée | 64/3/51 → 77/1/40 (réussis/échecs/avertissements) | `reports/cis-audit/comparison.md` |
| Durcissement | RBAC minimal, Pod Security `restricted`, NetworkPolicy « tout refuser », chiffrement des secrets, journal d'audit, admission par empreinte, conteneur non root et lecture seule | `kubernetes/`, [KUBERNETES_HARDENING.md](KUBERNETES_HARDENING.md) |
| Détection en temps réel | 7 règles Falco, sonde eBPF | `falco/rules/app_rules.yaml`, `reports/runtime-detection/` |

Chaque contrôle est prouvé par une tentative qui doit **échouer** : image étrangère refusée, tag mutable refusé,
conteneur privilégié refusé, jeton de service absent, client non autorisé bloqué par la NetworkPolicy.

Chaque règle Falco est prouvée par un déclenchement réel, puis par un contrôle négatif : 30 requêtes normales, les
sondes du kubelet et 15 s d'inactivité ne produisent **aucune** alerte.

## 3. Vérifier en quelques minutes

Sans Docker, sans cluster, sans réseau : les deux suites de tests.

    python3 -m pytest app security/tests -q

Lire ensuite, dans cet ordre :

1. `reports/pipeline/summary.txt` : verdict de chaque étape du dernier pipeline complet.
2. `reports/image-scanning/base-image-block-github.md` : la porte 2 qui bloque une vraie image, le 2026-12-10.
3. `reports/cis-audit/comparison.md` : ce que le durcissement a corrigé, et ce qui reste.
4. `reports/runtime-detection/tests.log` : 7 règles sur 7 déclenchées.
5. `reports/source-scanning/rejected-commits/` et `reports/image-scanning/rejected-image/` : les blocages.

Les résultats GitHub sont visibles sur le dépôt : `cypheredvortex/devsecops-security-platform`, onglet **Actions**.

Pour refaire tourner la chaîne complète, suivre la section « Install » et « Run » du [README](../README.md).
Environ 15 Go de disque et 4 Go de mémoire libres sont nécessaires.

## 4. Où la chaîne tourne

| Fichier | Exécuté ? | Rôle |
|---|---|---|
| `scripts/pipeline.sh` | Oui | Pipeline complet sur l'hôte (étapes décrites ci-dessus) |
| `scripts/setup-local-ci.sh` | Oui | Crochet `git push` vers un dépôt nu local : même scripts, même résultat |
| `.gitlab-ci.yml` | **Non** | Même chaîne, pour un runner GitLab auto-hébergé. GitLab.com n'était pas accessible |
| `.github/workflows/ci.yml` | **Oui**, le 2026-12-10 | Même chaîne pour GitHub Actions : tests, porte 1, construction, porte 2. Résultat : tests 34/34 réussis, porte 1 `PASS`, porte 2 `BLOCKED` sur 9 CVE HIGH corrigeables de l'image de base `python:3.12-slim` (glibc, OpenSSL, zstd). Publier et déployer exigent le registre et le cluster locaux |

## 5. Limites à connaître

Ces limites sont assumées et documentées ; elles ne sont pas cachées.

- **Première validation sur la VM** : la base de vulnérabilités de Trivy était inaccessible. Le mode
  `ALLOW_DEGRADED=1` couvre les paquets Python. La version de livraison refuse de publier une image sur la base
  d'un résultat dégradé.
  Le 2026-12-10, GitHub Actions a pu télécharger cette base : Trivy a trouvé 9 CVE HIGH corrigeables dans
  `python:3.12-slim`, et la porte 2 les a bloquées. Preuve : `reports/image-scanning/base-image-block-github.md`.
  L'image par défaut utilise désormais une base Alpine mise à jour pendant la construction.
- **GitLab CI n'a jamais été exécuté** : GitLab.com était inaccessible. GitHub Actions, lui, a exécuté la même
  chaîne le 2026-12-10 (voir le tableau ci-dessus). Les scripts sont identiques dans les trois cas.
- **Kind n'a pas été utilisé** : l'image de Kind exige un registre. K3s a un paquet d'images hors ligne.
- **Pas de signature d'images** : l'admission vérifie l'origine de l'image, pas qu'elle a passé la porte. Le
  registre local n'a pas d'authentification. Correctif prévu : cosign, vérifié à l'admission.
- **La politique est lue dans le commit testé** : un contributeur peut l'affaiblir. Correctif : branche protégée
  avec revue obligatoire, ou politique dans un projet séparé.
- **Aucune revendication de conformité CIS** : profil antérieur à Kubernetes 1.34, nœud unique, etcd absent.
- Application : SQLite éphémère, une réplique, pas de TLS. C'est une cible de démonstration, pas un service public.

## 6. Reproductibilité

Versions épinglées et vérifiées par empreinte dans `scripts/install-tools.sh` : Semgrep 1.188.0, Gitleaks 8.24.3,
Trivy 0.77.0, pip-audit 2.10.1, registre distribution 3.0.0, K3s v1.34.9, kube-bench 0.17.0, Falco 0.45.2.
Dépendances applicatives verrouillées par hachage dans `app/requirements.txt`.
