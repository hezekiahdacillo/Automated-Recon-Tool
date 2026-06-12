"""Reporting: Jinja2 HTML templates and HTML/PDF renderers.

The data layer (Store.host_view + counts) is kept separate from presentation;
renderers consume plain dicts so templates can change without touching recon.
"""
