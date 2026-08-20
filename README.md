# Projeto 02 - Scanner de Portas TCP

Scanner de portas multithreaded com deteccao de banner de servico.

## Uso

```bash
# Scan portas 1-1024 (padrao)
python3 port_scanner.py 192.168.1.1

# Scan portas especificas
python3 port_scanner.py 192.168.1.1 -p 80,443,8080

# Scan com range customizado
python3 port_scanner.py 192.168.1.1 -p 1-65535

# Saida JSON
python3 port_scanner.py 192.168.1.1 --json

# Configurar timeout e threads
python3 port_scanner.py 192.168.1.1 -t 2 -T 200
```

## Recursos
- Multithreaded (configuravel ate N threads)
- Deteccao de banner de servico (service fingerprinting)
- Base de dados de portas/servicos comuns
- Saida em texto ou JSON
- Timeout configuravel por porta

## Aviso Legal
Use apenas em redes e sistemas proprios ou com autorizacao explicita.
