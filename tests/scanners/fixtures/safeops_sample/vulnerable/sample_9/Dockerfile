FROM node:latest AS builder
        ENV DEBUG=true
        RUN jest
RUN fastapi
RUN apt-get install python
RUN apt install sinatra
        COPY . /home
        
        FROM redis:latest
        COPY --from=builder /app /app
        EXPOSE 5000
        CMD ["go", "run", "main.go"]
        USER nobody
        HEALTHCHECK --interval=5s CMD exit 0