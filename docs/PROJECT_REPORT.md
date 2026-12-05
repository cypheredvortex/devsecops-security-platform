# Rapport de projet : Sécurité des conteneurs et DevSecOps

## 1. Problématique
Du code vulnérable, des secrets exposés ou une image non contrôlée peuvent atteindre la production si la sécurité
n'est vérifiée qu'en fin de cycle. Une fois déployé, un conteneur compromis passe inaperçu sans surveillance.

## 2. Objectifs
1. **Prévention** : bloquer la livraison selon une politique documentée.
2. **Durcissement** : auditer le cluster (CIS) et corriger les faiblesses.
3. **Détection** : alerter sur les comportements suspects à l'exécution.

## 3. Architecture
Un seul hôte Linux : dépôt Git, pipeline, scanners, registre local, cluster K3s et Falco. Les diagrammes sont dans
[ARCHITECTURE.md](ARCHITECTURE.md). La chaîne est : commit → tests → analyse des sources → porte 1 → construction →
analyse de l'image → porte 2 → registre → déploiement par empreinte → surveillance.

## 4. Méthodologie
Découverte de l'environnement, puis implémentation par étapes avec un test à chaque étape. Chaque scanner est validé
par un cas volontairement défectueux ; chaque contrôle Kubernetes par une tentative qui doit échouer ; chaque règle
Falco par un déclenchement réel.

## 5. Outils
Flask, Docker, Semgrep 1.188.0, Gitleaks 8.24.3, Trivy 0.77.0, pip-audit 2.10.1, registre distribution 3.0.0,
K3s v1.34.9, kube-bench 0.17.0, Falco 0.45.2.

## 6. Écarts par rapport au cahier des charges
La validation a eu lieu sur une machine virtuelle cloud et non sous Windows/WSL. Les registres publics, GitLab.com et
le site de paquets Falco y étaient bloqués :
- K3s remplace Kind ;
- un script déclenché par `git push` remplace GitLab CI (le fichier `.gitlab-ci.yml` **n'a jamais été exécuté**) ;
- l'image de base est construite depuis les archives Ubuntu ;
- **la base de vulnérabilités de Trivy était inaccessible** : pip-audit couvre les seuls paquets Python, en mode
  explicitement signalé « DEGRADED ». **Les CVE du système d'exploitation de l'image n'ont pas été vérifiées** ;
- Falco a été compilé depuis les sources avec deux correctifs propres à cette machine.

## 7. Mécanismes de sécurité
- Application : mots de passe hachés, jetons signés à durée limitée, requêtes paramétrées, refus de démarrer sans clé.
- Porte de sécurité : échec fermé (un scanner en erreur n'est jamais un succès), exceptions datées et approuvées.
- Image : exécution non root, déploiement par empreinte.
- Cluster : RBAC minimal, Pod Security `restricted`, NetworkPolicy « tout refuser », chiffrement des secrets,
  journal d'audit, politique d'admission des images.
- Exécution : sept règles Falco.

## 8. Tests et résultats
- 16 tests applicatifs et 18 tests de la porte de sécurité réussis.
- Secret fictif, code vulnérable, dépendance vulnérable et image non conforme : tous bloqués.
- Commit conforme : déployé, empreinte en cours d'exécution vérifiée.
- 20 contrôles actifs Kubernetes réussis.
- Audit CIS : 64 réussis / 3 échecs / 51 avertissements avant ; **77 / 1 / 40** après. L'échec restant concerne etcd,
  absent de ce cluster.
- Falco : 7 règles sur 7 déclenchées, aucune alerte pendant un court trafic normal.

Un défaut réel a été trouvé par la chaîne : le compte de déploiement pouvait gérer les Services. Le droit a été retiré.

Le détail figure dans [TESTING.md](TESTING.md).

## 9. Limites et risques résiduels
- Critères partiels : analyse CVE par Trivy (A5, A6), pipeline GitLab (A7, A15).
- La politique de sécurité est lue dans le commit testé : un contributeur peut l'affaiblir sans revue obligatoire.
- Pas de signature d'images ; registre local sans authentification.
- Un runner GitLab de type shell exécute le code du dépôt sur l'hôte.
- SQLite éphémère, une seule réplique, pas de TLS ni de limitation des tentatives de connexion, pas de révocation.
- Falco : identification par cgroup et UID, alertes uniquement dans un fichier.
- Audit CIS sur un nœud unique avec un profil antérieur à Kubernetes 1.34 : **aucune conformité de production n'est
  revendiquée**.
- Image de base non épinglée par empreinte.

## 10. Améliorations
Exécuter le pipeline sur GitLab avec Trivy complet ; signer les images (cosign) et vérifier la signature à
l'admission ; installer Falco officiel avec les métadonnées Kubernetes et transférer les alertes ; ajouter les jeux
de règles Semgrep du registre ; étendre les NetworkPolicies aux autres espaces de noms.

## 11. Conclusion
Les trois capacités demandées (prévention, durcissement, détection) ont été démontrées par des exécutions réelles et
reliées entre elles sur une même application. La chaîne n'est pas encore validée sur l'environnement cible ni sur
GitLab, et l'analyse des CVE reste incomplète : ce sont les trois points à traiter avant de considérer le projet
terminé.
