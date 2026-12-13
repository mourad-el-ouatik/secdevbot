FROM ruby:latest AS builder
        
        
        COPY --chown=nobody:nobody . /data
        WORKDIR /opt/app
        FROM python:latest
        COPY --from=builder /opt/app /opt/app
        EXPOSE 3000
        CMD ruby app.rb
        
        HEALTHCHECK --interval=5s CMD exit 0