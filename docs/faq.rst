**************************
Frequently Asked Questions
**************************

API/Design
==========

*Why have a separate engine for server and client?  Surely traffic
could be differentiated as much as it needs to be internally in one
engine?*

Each engine has a single role.  Set :macro:`LSENG_SERVER` to accept
incoming connections, or omit it to initiate connections.  The two roles
have different defaults and handle unknown connection IDs differently.
An application that does both should create two engines.

*How do I use zero-length source connection IDs on the client?*

Set :member:`lsquic_engine_settings.es_scid_len` to zero and use a
distinct local port for each connection.  Without a destination
connection ID in short headers, the client engine uses the local port
to find the connection.
