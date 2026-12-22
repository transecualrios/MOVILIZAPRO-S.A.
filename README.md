# MOVILIZAPRO S.A. — Paquete inicial para GitHub y Render

## Contenido
- Aplicación web adaptable a computadora y celular.
- Módulos: Resumen, Propietarios, Unidades, Liquidaciones, Pagos, Descuentos, Ficha de Propietario, Usuarios y Auditoría.
- Base de datos PostgreSQL en Render (SQLite para ejecución local).
- Registro, edición y eliminación de registros operativos con auditoría.
- En Usuarios: **Restablecer todo** (con confirmación) y **Extraer a Excel** (archivo XLSX con hojas por módulo y auditoría).
- Base inicialmente vacía en los módulos operativos. Se crea únicamente el registro de la cuenta principal dentro de Usuarios.

## Despliegue
1. Descarga y descomprime el ZIP.
2. Sube el contenido de la carpeta `MOVILIZAPRO_FINAL` a un repositorio nuevo de GitHub.
3. En Render elige **New > Blueprint**, conecta el repositorio y confirma la creación del servicio y la base PostgreSQL que define `render.yaml`.
4. Espera a que termine el despliegue y abre la URL que Render asigne.

## Importante antes de usar con información real
Este paquete es una **base funcional inicial**, no debe considerarse todavía un sistema de producción. La interfaz incluye administración básica de registros, exportación, restablecimiento y bitácora; aún requiere completar y validar autenticación segura, autorización real por usuario, aprobaciones de eliminación, reglas financieras completas (comisiones, cuotas, rechazos de cheques y saldos consolidados), adjuntos y notificaciones. El nombre “Administrador principal” en Usuarios es un registro de referencia, no una cuenta de inicio de sesión autenticada. No cargues datos sensibles ni uses el sistema para operaciones reales hasta completar esas protecciones.

## Base vacía
Al iniciar, no se insertan propietarios, unidades, liquidaciones, pagos ni descuentos. El restablecimiento elimina esos datos, conserva el registro marcado como administrador principal y mantiene la auditoría.
