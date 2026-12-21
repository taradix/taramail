TaraMail
========

.. image:: https://github.com/taradix/taramail/actions/workflows/test.yml/badge.svg
   :target: https://github.com/taradix/taramail/actions/workflows/test.yml
   :alt: Test

Mail server with webmail, calendar and spam filtering.

Setup
-----

Copy ``.env.example`` to ``.env`` and fill in the values:

.. code-block:: text

    cp .env.example .env

Issue the first certificate, as described in `taracert
<https://github.com/taradix/taracert#first-certificate>`_.

Deploy:

.. code-block:: text

    make deploy


Contributing
------------

See `how to contribute <https://github.com/taradix/.github/blob/main/docs/CONTRIBUTING.md>`_.
