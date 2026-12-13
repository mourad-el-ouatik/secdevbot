# Fichier de test : Dockerfile volontairement vulnérable
FROM ubuntu:latest

# Mauvais utilisateur
USER root

# Installation sans --no-install-recommends et sans épingler les versions
RUN apt-get update && apt-get install -y curl

# Exposition d'un port inutile
EXPOSE 22