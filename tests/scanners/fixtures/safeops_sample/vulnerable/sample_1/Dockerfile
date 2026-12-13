FROM nginx:latest AS builder
        ENV DEBUG=true
        RUN nodejs
        COPY ./src /src
        WORKDIR /opt/app
        FROM golang:latest
        COPY --from=builder /opt/app /opt/app
        EXPOSE 80
        CMD ["ruby", "app.rb"]
        USER 1000
        HEALTHCHECK CMD netstat -tulpn || exit 1