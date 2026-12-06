# Gestor de Creación de Clientes · V2.2

Aplicación web estática para gestionar solicitudes de acceso y expedientes PDF.

## Publicar en GitHub Pages

1. Crea un repositorio en GitHub.
2. Sube el contenido de esta carpeta a la raíz del repositorio.
3. En **Settings → Pages**, selecciona **Deploy from a branch**.
4. Selecciona la rama `main` y la carpeta `/(root)`, y guarda.
5. Abre la dirección que GitHub Pages genere.

El archivo de entrada es `index.html`.

## Probar en Android

Abre la dirección publicada con Chrome. En el primer inicio, crea la cuenta administradora. Para probar localmente, también puedes descargar `index.html` y abrirlo en Chrome.

## Alcance y limitaciones importantes

- Esta versión es una demostración local: los usuarios y registros se guardan en el almacenamiento del navegador/dispositivo.
- No existe todavía una base de datos central ni sincronización entre vendedores o dispositivos.
- Los datos locales de un navegador no se comparten automáticamente con otros usuarios.
- GitHub Pages solo aloja archivos estáticos; no proporciona autenticación segura ni almacenamiento privado de expedientes.
- No uses datos personales reales ni documentos confidenciales en esta versión pública de prueba.
- Para operar en producción hace falta integrar un backend con autenticación, permisos validados en el servidor y almacenamiento privado de PDF.

## Respaldos

Las versiones anteriores se conservan en `_respaldo/`. GitHub Pages omite por defecto las carpetas cuyo nombre comienza con guion bajo.
