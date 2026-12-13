# Fichier de test : Dockerfile sécurisé (zéro vulnérabilité attendue)
FROM ubuntu:22.04@sha256:3f85b7caad41a95462cf5b787d8a04604c8262cdcdf9a472b8c52ef0b87bb6a9

# Création et utilisation d'un utilisateur non-root
RUN groupadd -r appuser && useradd -r -g appuser appuser
USER appuser

# Installation propre (versions figées + no-install-recommends + clean cache)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    curl=7.81.0-1ubuntu1.15 && \
    rm -rf /var/lib/apt/lists/*

# Healthcheck défini
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost/ || exit 1

CMD ["curl", "--version"]