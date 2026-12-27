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
