# MOVILIZAPRO S.A. — paquete corregido para GitHub y Render

## Contenido
- Aplicación web adaptable a computadora y celular.
- Módulos: Resumen, Propietarios, Unidades, Liquidaciones, Pagos, Descuentos, Ficha de Propietario, Usuarios y Auditoría.
- PostgreSQL en Render y SQLite para pruebas locales.
- Registro, edición y eliminación de registros operativos con auditoría.
- Exportación a Excel y restablecimiento de datos operativos.

## Correcciones incluidas
- La página principal ahora se sirve desde `static/index.html`, incluido en este paquete.
- Comisión: semanal 12% y mensual 8%. Se descuenta del valor ingresado. Se muestran valor bruto, comisión, neto, pagos aplicados y saldo.
- Pagos: los pagos confirmados se distribuyen automáticamente entre las liquidaciones de ese propietario y las placas seleccionadas, en orden de registro. Una liquidación queda Pagada cuando su saldo llega a cero y Pago parcial si queda saldo.
- Rechazar un pago revierte sus aplicaciones y recalcula los saldos.
- Descuentos: nacen como Pendiente de aprobación. Aprobar aplica la primera cuota al saldo de la liquidación correspondiente; se muestra la próxima fecha según frecuencia semanal o mensual. En la fecha indicada se puede aplicar la siguiente cuota. Rechazar no afecta el saldo.
- Los datos de liquidaciones de versiones anteriores se normalizan al iniciar, usando valor bruto menos comisión. Los pagos existentes se vuelven a distribuir al iniciar.

## Despliegue
1. Descomprime el ZIP.
2. Sube el contenido de esta carpeta a tu repositorio de GitHub (incluyendo `main.py`, `Dockerfile`, `render.yaml`, `requirements.txt` y `static/`).
3. En Render, ejecuta un nuevo despliegue del servicio conectado al repositorio.
4. Espera a que termine y prueba primero con datos de prueba.

## Importante
Este paquete mejora la lógica financiera solicitada, pero el proyecto original no incluye autenticación segura ni permisos reales por usuario. Por eso, aunque la pantalla identifique las acciones como realizadas por “Administrador”, los endpoints todavía no verifican la identidad del usuario. No lo uses con datos sensibles ni operaciones reales hasta implementar inicio de sesión y autorización segura. Haz una copia de seguridad de la base de datos antes de desplegar esta versión, especialmente si ya contiene movimientos.

## Acceso con usuario y contraseña

La aplicación ahora muestra una pantalla de acceso antes de abrir el panel principal.

- En el primer ingreso, la pantalla solicitará crear la cuenta administradora inicial.
- El usuario debe tener al menos 3 caracteres y la contraseña al menos 10 caracteres.
- Después de crearla, esa misma cuenta se utilizará para los siguientes ingresos.
- La sesión se mantiene hasta 12 horas y se puede cerrar desde el botón **Cerrar sesión**.
- Las contraseñas se guardan mediante derivación PBKDF2; no se guardan en texto visible.
- Las rutas de datos y el archivo de la aplicación quedan protegidos por sesión.

**Importante:** conserve el usuario y la contraseña creados. Si pierde esas credenciales, no elimine ni reinicie la base de datos; solicite un procedimiento de recuperación.
