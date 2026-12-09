"""Authenticated, CSRF-protected team workspace and durable progress read API."""
from flask import g, jsonify, redirect, render_template, request, url_for
from reconai.core import team
from web import access


def install(app):
    access.READ_ENDPOINTS.update({'team_page','team_job_page','team_job_events'})
    access.WRITE_ENDPOINTS.update({'team_update_action','team_save_view','team_remove_view'})

    def page(error=None,status=200):
        data=team.workspace(g.identity['id'],request.values.get('target',''),request.values.get('assessment',type=int))
        return render_template('team.html',**data,error=error),status

    def failure(exc):
        status=409 if isinstance(exc,team.Conflict) else 403 if isinstance(exc,PermissionError) else 404 if isinstance(exc,LookupError) else 400
        # Returning the workspace preserves context; no mutation is retried automatically.
        return render_template('team_error.html',message=str(exc),target=request.values.get('target',''),note=request.form.get('note','')[:2000]),status

    @app.get('/team')
    def team_page():
        # Retired interface; historical workflow records and APIs remain intact.
        return redirect('/#section=overview', code=302)

    @app.post('/team/actions')
    def team_update_action():
        try:
            team.update_action(int(request.form['assessment']),request.form['remediation_id'],g.identity['id'],
                owner=int(request.form['owner']) if request.form.get('owner') else None,
                due=request.form.get('due'),state=request.form.get('state'),note=request.form.get('note',''),
                revision=int(request.form['revision']),request_id=access.request_id())
            return redirect(url_for('team_page',target=request.form.get('target',''),assessment=request.form['assessment'],saved=1),code=303)
        except (ValueError,PermissionError,LookupError) as exc:
            return failure(exc)

    @app.post('/team/views')
    def team_save_view():
        try:
            team.save_view(g.identity['id'],request.form.get('name'),request.form.get('target'))
            return redirect(url_for('team_page',target=request.form.get('target','')),code=303)
        except (ValueError,PermissionError) as exc:
            return failure(exc)

    @app.post('/team/views/<int:view_id>/remove')
    def team_remove_view(view_id):
        try:
            team.remove_view(g.identity['id'],view_id)
            return redirect(url_for('team_page'),code=303)
        except (ValueError,PermissionError,LookupError) as exc:
            return failure(exc)

    @app.get('/api/jobs/<int:job_id>/events')
    def team_job_events(job_id):
        try:
            after=int(request.args.get('after','0'))
            if not 0<=after<=9223372036854775807:
                raise ValueError('Invalid event cursor.')
            return jsonify(team.job_events(job_id,after))
        except LookupError as exc:
            return jsonify(error=str(exc)),404
        except ValueError as exc:
            return jsonify(error=str(exc)),400

    @app.get('/team/jobs/<int:job_id>')
    def team_job_page(job_id):
        try:
            after=int(request.args.get('after','0'))
            if not 0<=after<=9223372036854775807:
                raise ValueError('Invalid event cursor.')
            result=team.job_events(job_id,after)
            return render_template('team_job.html',job_id=job_id,**result)
        except (LookupError,ValueError) as exc:
            return failure(exc)
