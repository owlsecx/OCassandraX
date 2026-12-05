# OCassandraX — offline NoSQL wide-column / document-store configuration auditor.
#
# Audits Cassandra, ScyllaDB, CouchDB and Memcached configuration for the usual
# exposures: no/weak authentication, missing TLS, JMX/Erlang exposure, UDF RCE,
# permissive CORS and insecure cookies. Strictly read-only and offline — it
# never connects to a database.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
