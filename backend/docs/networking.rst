Networking
==========

Forward these TCP ports from the router to the server:

* 25 for SMTP, from other mail servers
* 465 and 587 for submission, from mail clients
* 993 for IMAPS and 995 for POP3S
* 80 and 443 for the web interface and its certificate, unless a reverse
  proxy in front of the server already holds them
* 4190 for ManageSieve, only for mail clients that edit filters themselves:
  SOGo reaches it inside Docker
* 10028 for the socketmap, only for a relay that looks up its relay domains
  here, like taramx

Leave 110 and 143 closed: they're the plaintext POP3 and IMAP.

Point the domain's ``MX`` record and the server's name at the server's public
address. The taradix hosts are set up with the `taradix runbooks`_.

.. _taradix runbooks: https://github.com/taradix/.github/tree/main/docs/runbooks
