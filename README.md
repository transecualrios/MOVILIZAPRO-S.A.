# MOVILIZAPRO S.A. — Plataforma de Gestión Contable

## Actualización de acceso y administración de usuarios

- El acceso utiliza cuentas guardadas en la tabla `auth_users` con contraseñas derivadas mediante PBKDF2-SHA256; nunca se almacena la contraseña en texto plano.
- Los nombres de usuario se normalizan a minúsculas para evitar errores por mayúsculas/minúsculas.
- En el módulo **Usuarios**, el administrador puede crear una cuenta de acceso asignando nombre, usuario, contraseña, rol y permisos.
- Al editar un usuario, dejar la contraseña vacía conserva la clave actual; escribir una nueva permite actualizarla.
- Cada fila dispone de **Restablecer contraseña**, que solicita una nueva contraseña y su confirmación.
- La cuenta administradora principal preexistente se vincula automáticamente al primer registro de autenticación, sin eliminar usuarios ni datos.
- Las tablas de PostgreSQL existentes se conservan; no se ejecuta ningún reinicio de datos.

## Despliegue

Subir el contenido de esta carpeta al repositorio GitHub conectado a Render. Mantener la variable `DATABASE_URL` existente y no borrar la base de datos.

Contraseñas: mínimo 10 caracteres.

## Recuperación segura del administrador (uso excepcional)

Esta versión agrega `/recuperar-acceso` y el endpoint `POST /api/auth/recover`.
Para habilitarlo temporalmente, el propietario debe agregar en Render una variable de entorno llamada `MOVILIZAPRO_RECOVERY_KEY` con una clave aleatoria de al menos 24 caracteres. Después del despliegue, abrir `https://TU-DOMINIO/recuperar-acceso`, introducir esa clave, elegir un usuario y una contraseña nueva (mínimo 10 caracteres) y completar la recuperación. La clave se acepta una sola vez; la aplicación registra el evento y conserva los datos operativos. Tras recuperar el acceso, eliminar inmediatamente `MOVILIZAPRO_RECOVERY_KEY` de las variables de entorno de Render.

No modificar ni eliminar `DATABASE_URL`, la base PostgreSQL ni otras variables existentes. La recuperación actualiza solo las credenciales de la cuenta administradora principal.
