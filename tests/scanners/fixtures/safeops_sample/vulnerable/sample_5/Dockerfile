FROM python:latest AS builder
        ENV DEBUG=true
        
        COPY ./src /src
        
        FROM golang:latest
        COPY --from=builder /src /src
        EXPOSE 5432
        CMD node server.js
        USER luis
        HEALTHCHECK CMD ps aux || exit 1