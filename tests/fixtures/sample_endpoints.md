# SecAgent Lab Markdown API

Base URL: http://localhost:4000/

## Endpoints Principales

| Método | Ruta                   | Parámetros                                    | Autenticación | Descripción        |
| :------ | :--------------------- | :--------------------------------------------- | :------------- | :------------------ |
| GET     | /api/orders/{order_id} | order_id (path:integer*)                       | Bearer         | Consultar orden     |
| GET     | /api/comments          | page (query:int)                               | Pública       | Listar comentarios  |
| POST    | /api/comments          | author (body:string*), content (body:string*)  | Bearer         | Publicar comentario |
| POST    | /api/orders            | product_id (body:integer*), note (body:string) | Bearer         | Crear orden         |
| POST    | /auth/login            | email (body:string*), password (body:string*)  | Pública       | Iniciar sesión     |
