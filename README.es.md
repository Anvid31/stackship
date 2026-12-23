<div align="center">

# 🚢 stackship

**Despliega cualquier proyecto docker-compose en Portainer CE, solo si pasa un control de seguridad local.**

Construye, prueba, escanea con Trivy y OWASP ZAP y despliega por la API de Portainer.
No necesita registro de imágenes ni CI. Funciona desde tu equipo o desde GitHub Actions.

[English](README.md)

</div>

![Cómo funciona stackship: el proyecto compose se escanea, construye y prueba en tu máquina o en el runner de CI. Si el control de seguridad bloquea, se detiene y el servidor queda intacto. Si pasa, las imágenes y el stack van a Portainer por su API, con comprobación de salud y, si hace falta, rollback.](docs/images/how-it-works.es.png)

![Demo en terminal: stackship bloquea un despliegue por dos CVE HIGH en gunicorn; al actualizarlo, el despliegue pasa y la app queda sana en Portainer.](docs/images/demo.gif)

## Por qué

Casi todas las herramientas para desplegar en Portainer suponen un pipeline de CI,
un registro de imágenes y un Portainer accesible desde internet. Muchos equipos no
tienen nada de eso: un servidor on-premise, una red privada, a veces sin CI
permitido, y una rutina manual de `docker save`, subir `.tar` y pegar YAML en la
interfaz. stackship convierte esa rutina en un comando y agrega los controles que
un despliegue manual suele saltarse.

- **Lee tu compose tal como está**, sin plantillas, y avisa antes de desplegar lo
  que no funcionaría en el servidor (archivos montados, rutas de WSL, `configs: file:`).
- **Control de seguridad local:** Trivy (código, secretos, Dockerfile, imágenes) y
  ZAP (la app corriendo y su OpenAPI). Bloquea CVE CRITICAL/HIGH con parche,
  secretos y alertas High.
- **Sin registro:** las imágenes van directo al Docker de Portainer.
- **Versiones reales** con el commit de git, verificación en el servidor, rollback
  en un comando (o automático) y limpieza de versiones viejas.
- **Evidencia:** informe HTML por versión y el resultado guardado en el propio
  stack, incluyendo quién autorizó saltarse el control y por qué.
- **Seguro por defecto:** certificado de Portainer fijado por huella SHA-256,
  confirmación escrita para producción y rechazo de valores de desarrollo.

## Instalación

```bash
curl -fsSL https://raw.githubusercontent.com/Anvid31/stackship/main/install.sh | bash
```

Requisitos: Python 3.9+, Docker con `docker compose` y git (recomendado). No hay
que instalar Trivy ni ZAP: corren desde sus imágenes oficiales de Docker.

## Uso rápido

```bash
stackship setup        # una vez por máquina: URL de Portainer, huella TLS, API key
cd mi-proyecto
stackship plan         # qué detectó y el stack exacto que enviaría; no toca nada
stackship diff         # qué cambiaría un despliegue en el stack del servidor; no toca nada
stackship scan         # build + smoke test + Trivy + ZAP, sin desplegar
stackship scan --url https://app.example.com   # escaneo pasivo con ZAP de una app ya publicada
stackship              # los mismos controles que scan y, si pasan, despliega
stackship status       # versión actual y anterior, seguridad, contenedores
stackship logs         # últimas líneas de los contenedores en el servidor (-n = líneas)
stackship rollback     # vuelve a la versión anterior
stackship ui           # informes de seguridad de cada versión en el navegador (solo lectura)
```

Para revisar las zonas con inicio de sesión, entrega a ZAP una credencial de
prueba de tu app **local**: `STACKSHIP_ZAP_AUTH="Bearer <token>" stackship scan`
(con cookie de sesión, agrega `STACKSHIP_ZAP_AUTH_HEADER=Cookie`). No hay flujo de
login: usa un token que dure todo el escaneo y confirma en el informe que aparecen
las URL protegidas, porque un token vencido no hace fallar el escaneo.

`scan --url` no ataca, pero sí sigue enlaces: usa una cuenta de prueba con pocos permisos.
Su credencial va en `STACKSHIP_ZAP_URL_AUTH`; la local nunca se envía a la app publicada.
Con `--full` envía ataques reales que pueden modificar datos, y antes pide escribir el
dominio. Escanea solo aplicaciones que estés autorizado a probar.

En GitHub Actions: `uses: Anvid31/stackship@v1` (ver [ejemplos](examples/workflows/)).
Los comandos, las opciones, la política de seguridad y las excepciones justificadas
(`.trivyignore`, `.zap/rules.tsv`) están en el [README en inglés](README.md) y en la
[referencia de la CLI](docs/CLI-CONTRACT.md).

## Skills para agentes de IA

Dos skills, `stackship-local` y `stackship-actions`, guían a un agente para
configurar todo e interpretar los resultados. En Claude Code:

```
/plugin marketplace add Anvid31/stackship
/plugin install stackship@stackship
```

Para agentes y scripts, `plan`, `diff` y `status` aceptan `--json`, y cada escaneo genera un
`summary.json`: [formatos](docs/CLI-CONTRACT.md#json-output).

## Licencia

[MIT](LICENSE) © Juan David Mendoza Díaz
