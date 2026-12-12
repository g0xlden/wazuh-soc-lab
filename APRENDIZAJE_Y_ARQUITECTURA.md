# Aprendizaje y arquitectura: Wazuh SOC Lab

Este documento explica el laboratorio en castellano, para que puedas contarlo en una
entrevista de SOC con tus palabras y sin inventar nada. Todo lo que dice acá lo podés
mostrar en vivo con `docker compose up -d` y `lab-simulate all`.

## 1. Qué es un SIEM y qué es Wazuh

Un **SIEM** (Security Information and Event Management) junta los logs de muchas
máquinas en un solo lugar, los normaliza y aplica **reglas de detección** para generar
**alertas**. El analista SOC no lee logs crudos: revisa alertas, decide si son reales
(*true positive*) o ruido (*false positive*) y actúa.

**Wazuh** es un SIEM/XDR open source. Tiene tres piezas centrales y un agente:

| Pieza | Qué hace | Equivalente en otros SIEM |
|---|---|---|
| **Agente** | Corre en cada endpoint. Lee logs (`/var/log/auth.log`), vigila archivos (FIM), inventario | Forwarder de Splunk, agente de Elastic |
| **Manager** | Recibe eventos de los agentes, los **decodifica** y les aplica **reglas** | Motor de correlación |
| **Indexer** | Guarda las alertas para buscarlas (es OpenSearch) | Índices de Splunk / Elasticsearch |
| **Dashboard** | Interfaz web para buscar, ver gráficos y MITRE ATT&CK | Splunk Web / Kibana |

## 2. Arquitectura del laboratorio

```
                 tu PC (Docker)
 ┌─────────────────────────────────────────────────────────────┐
 │  wazuh.agent (Ubuntu 22.04, hostname lab-ubuntu-01)         │
 │   sshd + sudo + rsyslog -> /var/log/auth.log                │
 │   FIM en /etc/passwd, /etc/shadow, /etc/sudoers, .ssh/      │
 │   lab-simulate (genera la actividad "atacante")             │
 │            │ eventos cifrados, puerto 1514 (TCP)            │
 │            ▼                                                │
 │  wazuh.manager  -- decoders + reglas (soc_lab_rules.xml)    │
 │            │ alertas (Filebeat, TLS)                        │
 │            ▼                                                │
 │  wazuh.indexer (OpenSearch)                                 │
 │            ▲ consultas                                      │
 │  wazuh.dashboard  -> https://localhost (solo tu PC)         │
 └─────────────────────────────────────────────────────────────┘
```

- `wazuh.certs` corre una sola vez al principio: crea los certificados TLS con los que
  se hablan indexer, manager y dashboard.
- El agente se **enrola solo** contra `wazuh.manager` al arrancar (no hay que copiar claves a mano).
- El Dashboard escucha solo en `127.0.0.1`: nadie de tu red lo ve.
- Para que entre en 4–6 GB de RAM: el indexer usa 1 GB de heap y la detección de
  vulnerabilidades está apagada.

## 3. Cómo viaja un evento hasta ser alerta (lo más preguntado)

Ejemplo real del lab, un login SSH fallido:

1. **Evento**: sshd escribe en `/var/log/auth.log`:
   `sshd[1073]: Failed password for analyst from 127.0.0.1 port 59716 ssh2`
2. **Recolección**: el agente lee esa línea (`<localfile>` en `agent/ossec.conf`) y la manda al manager.
3. **Decodificación**: el decoder `sshd` extrae campos: `srcip=127.0.0.1`, `dstuser=analyst`.
4. **Reglas**: la regla de Wazuh 5760 ("sshd: authentication failed") matchea.
   Nuestra regla 100100 cuenta: si ve **5 de esas desde la misma IP en 2 minutos**, dispara
   "SSH brute force" con nivel 10 y MITRE T1110.001.
5. **Correlación**: si después llega un login exitoso (regla 5715) desde la misma IP,
   la regla 100101 dispara con nivel 13: alguien adivinó la contraseña.
6. **Alerta**: se escribe en `alerts.json`, Filebeat la manda al indexer y la ves en el Dashboard.

Frase para la entrevista: *"Un evento suelto es informativo; la regla de frecuencia y la
correlación con el login exitoso convierten ruido en una alerta accionable."*

## 4. Las reglas propias y por qué cada una

Todas están en `rules/soc_lab_rules.xml`, con IDs 100100–100132 (el rango 100000+ es el
reservado para reglas propias en Wazuh). Cada una se apoya en una regla oficial
(`if_sid`) y le agrega nivel, descripción clara y técnica MITRE.

| Escenario | Reglas | Técnica MITRE | Por qué importa |
|---|---|---|---|
| Fuerza bruta SSH | 100100, 100101 | T1110.001, T1078 | Es el ataque más común contra servidores Linux expuestos |
| sudo a root, shell de root, leer `/etc/shadow`, contraseñas erróneas | 100110–100113 | T1548.003, T1059.004, T1003.008 | Escalada de privilegios y robo de hashes de contraseñas |
| Usuario nuevo y agregado a `sudo` | 100120, 100121 | T1136.001, T1098 | Persistencia: el atacante se deja una cuenta propia |
| Cambios en archivos sensibles (FIM) | 100130–100132 | T1098, T1548.003, T1098.004 | Persistencia con sudoers o una clave SSH en `authorized_keys` |

Detalles que suman en una entrevista:

- **Niveles**: Wazuh va de 0 a 15. Usé 6 para "sudo a root" (normal para un admin),
  10–12 para cosas que un L1 debe mirar y 13 para "brute force + login exitoso".
- **FIM en tiempo real** (`realtime="yes"`): el cambio se reporta en segundos, no en el escaneo periódico.
- **`nodiff` en `/etc/shadow`**: Wazuh no guarda el contenido del archivo, porque tiene hashes de contraseñas.
  Para sudoers y SSH sí guarda el diff, así el analista ve exactamente qué línea se agregó.
- Un problema real que resolví: el primer `sudo` de un usuario no cae en la regla 5402
  sino en la 5403 ("first time user executed sudo"), así que la regla propia cuelga de las dos.

## 5. El simulador (`lab-simulate`)

Corre **solo dentro del contenedor del endpoint** (`docker compose exec wazuh.agent lab-simulate all`):

| Comando | Qué hace | Alertas esperadas |
|---|---|---|
| `ssh-bruteforce` | 8 contraseñas erróneas contra `127.0.0.1` y después la correcta | 100100, 100101 |
| `sudo` | 3 contraseñas de sudo erróneas, `sudo id`, `sudo bash`, `sudo cat /etc/shadow` | 100113, 100110, 100111, 100112 |
| `user` | crea `svc-backup` y lo agrega al grupo `sudo` | 100120, 100121, 100130 |
| `fim` | crea `/etc/sudoers.d/99-lab-persistence` y agrega una clave SSH a `analyst` | 100131, 100132 |
| `cleanup` | borra todo lo anterior | (alertas FIM de los archivos que vuelven atrás) |

No sale tráfico del contenedor ni toca tu PC: es actividad real, pero inofensiva.

## 6. Cómo se trabaja una alerta (playbooks)

En `docs/playbooks/` hay un playbook por familia de alertas con el mismo flujo de L1:

1. **Validar**: ¿qué pasó, quién, desde dónde, cuándo? ¿Hay un ticket de cambio que lo explique?
2. **Alcance**: ¿pasó en otros hosts? ¿qué hizo esa cuenta o IP antes y después?
3. **Contener**: bloquear IP, bloquear cuenta, restaurar el archivo, escalar a L2/IR.
4. **Documentar**: hechos, decisión y acciones, para el ticket.

En el lab la respuesta siempre es *true positive, prueba autorizada*, pero practicás el razonamiento.

## 7. Cómo se prueba que funciona

- **CI en GitHub Actions** (`.github/workflows/ci.yml`), en cada push:
  1. `docker compose config`, validación XML de reglas y configs, ShellCheck de los scripts.
  2. Levanta un manager de Wazuh y pasa los logs de `tests/logtest/` por `wazuh-logtest`:
     cada regla propia tiene que disparar.
  3. Levanta el lab completo, corre el simulador y espera que las 11 reglas lleguen al indexer.
- Las capturas del README son del Dashboard real de este lab, no maquetas.

## 8. Preguntas típicas de entrevista y cómo responderlas con este lab

- **¿Qué es un falso positivo y cómo lo bajás?** Una alerta que no es un ataque. Ejemplo:
  un admin que hace `sudo` todos los días. Se ajusta con niveles bajos (100110 es nivel 6),
  listas de usuarios esperados o excepciones en la regla, sin apagar la detección.
- **¿Diferencia entre decoder y regla?** El decoder extrae campos del log (IP, usuario);
  la regla decide si eso es interesante y con qué nivel.
- **¿Qué es FIM y para qué sirve?** Monitoreo de integridad: avisa cuando cambia un archivo
  crítico (hash, permisos, dueño). Detecta persistencia que no deja logs, como una clave en `authorized_keys`.
- **¿Qué es MITRE ATT&CK?** Un catálogo de tácticas (el *para qué*: persistencia, escalada)
  y técnicas (el *cómo*: T1136.001 crear cuenta local). Sirve para hablar un idioma común y ver huecos de cobertura.
- **¿Qué harías ante "login exitoso después de fuerza bruta"?** Tratar la cuenta como comprometida:
  bloquearla, cortar sesiones, revisar qué hizo (sudo, usuarios nuevos, FIM) y escalar.
- **¿Qué agregarías?** Active Response para bloquear la IP automáticamente, endpoints Windows
  con Sysmon, integración con VirusTotal, y mandar las alertas críticas a un canal de chat.

## 9. Qué podés poner en el CV (honesto)

> **Wazuh SOC Lab (proyecto propio)**: SIEM Wazuh 4.14 en Docker con endpoint Ubuntu;
> 11 reglas de detección propias mapeadas a MITRE ATT&CK (fuerza bruta SSH, abuso de sudo,
> creación de cuentas, FIM); simulador de ataques y playbooks de triage L1; CI con pruebas de reglas y end-to-end.

## 10. Glosario rápido

- **Alerta**: evento que una regla consideró relevante (nivel > 0).
- **Nivel**: gravedad de 0 a 15 en Wazuh.
- **FIM**: File Integrity Monitoring.
- **Decoder**: extrae campos de un log.
- **`if_sid` / `if_matched_sid`**: "esta regla depende de aquella" / "aquella ocurrió antes en la ventana de tiempo".
- **L1 / L2 / IR**: primer nivel de SOC (triage), segundo nivel (análisis), respuesta a incidentes.
