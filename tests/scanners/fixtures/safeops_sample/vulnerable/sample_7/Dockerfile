FROM python:latest AS builder
        ENV APP_ENV=dev
        RUN python3
        COPY --chown=nobody:nobody . /data
        WORKDIR /home/luis
        FROM openjdk:latest
        COPY --from=builder /home/luis /home/luis
        EXPOSE 3000
        CMD ["nginx", "-g", "daemon off;"]
        USER luis