# Horizm — guía en español

Herramienta Python de sellado de artefactos de investigación, verificación estática y ejecución de QA de confianza, sin dependencias externas de ejecución. Python 3.10+; la construcción requiere setuptools >=68.

- `seal`: copia un árbol estable a una carpeta temporal hermana y promueve mediante una operación nativa atómica sin reemplazo: Windows `os.rename`, Linux `renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)`. Si no está disponible o el sistema de archivos la rechaza, falla sin alternativa insegura.
- `verify`: no ejecuta código. Comprueba JSON canónico, rutas, archivos regulares, tamaños, SHA-256 y QA declarado. Puede exigir el digest externo de la versión esperada.
- `run-qa`: ejecución expresa de scripts de confianza, con verificación anterior y posterior anclada al digest inicial del manifiesto. No basta el código de salida cero.

**No es un sandbox.** `python -B -I` limita configuración del intérprete y bytecode, no los permisos del proceso. El QA puede escribir fuera del paquete, acceder a red y crear procesos. La comprobación posterior no revierte cambios ni detecta todos los efectos. No ejecutar material no confiable. Ver [SECURITY.md](SECURITY.md).

## Uso desde una copia local

```bash
python -m venv .venv
# Activar .venv según el sistema operativo.
python -m pip install .
python examples/reproducible_experiment/calculate.py
horizm seal examples/reproducible_experiment out/exp_v1 --qa-script qa_verify.py
horizm verify out/exp_v1
# Solo si se confía en el contenido:
horizm run-qa out/exp_v1 --timeout 15
```

El ejemplo sintético incluye contrato, CSV, cálculo, resultado congelado y QA. El cálculo debe coincidir con `result.json`.

Para fijar la versión, sustituir `DIGEST_ESPERADO` por el SHA-256 de 64 caracteres hexadecimales en minúscula obtenido por un canal independiente confiable:

```bash
horizm verify out/exp_v1 --expected-manifest-sha256 DIGEST_ESPERADO
```

El recibo incluido en el propio paquete acredita consistencia, no autenticidad. El formato canónico de Horizm no es RFC 8785: UTF-8 sin BOM, claves ordenadas, separadores compactos, LF final y números finitos. `--meta` admite JSON estricto sin exigir formato canónico en la entrada. Los directorios vacíos no se sellan; se comprueba la seguridad de sus rutas y se rechazan errores de enumeración.

La garantía de promoción se limita a la operación de no reemplazo nativa; no es garantía de durabilidad ante fallos de energía ni de protección frente a cambios concurrentes del árbol o sus ancestros. La ejecución de QA no valida por sí sola una conclusión científica.

Consulta [README.md](README.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) y [METHODOLOGY.md](METHODOLOGY.md). Versión 0.1.0; sin módulos nuevos. Licencia MIT.
