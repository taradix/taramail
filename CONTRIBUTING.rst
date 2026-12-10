How to contribute
=================

Thank you for thinking of contributing!


Reporting issues
----------------

Include the following information in your issue:

-   What you expected to happen.
-   What actually happened, with the full traceback if there was an
    error.
-   If possible, a `minimal reproducible example`_.
-   The versions you use, and whether the issue still happens on the
    latest code in ``main``.

.. _minimal reproducible example: https://stackoverflow.com/help/minimal-reproducible-example


Submitting patches
------------------

If there is no open issue for what you want to submit, open one for
discussion before working on a pull request.

Include the following in your patch:

-   Tests if your patch adds or changes code. Make sure they fail
    without your patch.
-   Updates to the relevant docs and docstrings.

Code is linted with `Ruff`_, which ``make check`` runs.

.. _Ruff: https://docs.astral.sh/ruff/


Setup
-----

Install:

-   `Git`_
-   `uv`_, which installs the Python version in ``.python-version``
-   ``make``
-   `Docker`_ with Compose
-   `Node.js`_, in the version in ``.nvmrc``

Clone the repository and install the environment:

.. code-block:: text

    git clone https://github.com/taradix/taramail.git
    cd taramail
    make setup

.. _Git: https://git-scm.com/downloads
.. _uv: https://docs.astral.sh/uv/getting-started/installation/
.. _Docker: https://docs.docker.com/engine/install/
.. _Node.js: https://nodejs.org/en/download


Development
-----------

Create a branch, commit as you go, and open a pull request that links
the issue it fixes with ``fixes #123``:

.. code-block:: text

    git switch -c <branch> origin/main
    git push -u origin <branch>

Run the tests and the checks before pushing:

.. code-block:: text

    make test
    make check

The integration tests start the services with Docker Compose.


Building the docs
-----------------

Build the docs in ``backend/docs`` with `Sphinx`_:

.. code-block:: text

    make -C backend docs

Open ``backend/build/html/index.html`` in your browser. When adding a module,
update the API docs:

.. code-block:: text

    cd backend && uv run sphinx-apidoc --force --implicit-namespaces -o docs taramail

.. _Sphinx: https://www.sphinx-doc.org/en/master/


Upgrading the database
----------------------

Generate an upgrade script under ``backend/alembic/versions`` with the
``api`` service:

.. code-block:: text

    docker compose run -u $(id -u):$(id -g) -v $(pwd)/backend/alembic:/app/alembic --build api \
      bash -c "alembic upgrade head && alembic revision --autogenerate -m '<message>'"

Read more about `Alembic <https://alembic.sqlalchemy.org/en/latest/>`__.
