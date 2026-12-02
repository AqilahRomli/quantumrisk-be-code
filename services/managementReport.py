# ==============================
# Standard Library
# ==============================
from datetime import datetime
import random
import string
from dateutil.relativedelta import relativedelta

# ==============================
# Third-Party Libraries
# ==============================
from cryptography.fernet import InvalidToken

# ==============================
# Internal Modules
# ==============================
from core.db import get_async_db
from core.security import encrypt, decrypt
from helper.permissions import PermissionDenied, has_permission


#------------ Report groups ------------------
# User counts and user lists include active users only (is_active); activity
# reports keep the history of users who were deactivated later.
# Which roles count under which department in the reports. This is the only
# place the reports list role names: to move a role to another department, or
# add a department, change it here (the dashboard shows whatever is listed).
# Users with Developer access are never counted.
# "activity_roles" (optional): the roles counted in the activity reports, when
# not every role of the group is (default: all of "roles").
REPORT_GROUPS = [
    {"key": "PM", "label": "PM Users", "roles": ["PM-User", "PM-Admin"]},
    {"key": "SC", "label": "SC Users", "roles": ["SC-User", "SC-Admin"]},
    {"key": "RAC", "label": "RAC Users", "roles": ["RAC-User"]},
    # BCCM-Admin manages the group; only the AM users' searches count as activity
    {"key": "BCCM", "label": "BCCM Users", "roles": ["AM-User", "BCCM-Admin"], "activity_roles": ["AM-User"]},
]

# Departments whose users run searches (the user activity reports)
ACTIVITY_GROUPS = ["PM", "SC", "BCCM"]

# Whose user data a viewer sees on the dashboard (user counts, user lists,
# logins and activity). user-reporting.view-all: every user, including roles in
# no group (Admin has it). Otherwise the groups of the scope permissions held;
# no scope permission = no user data.
VIEW_ALL_USERS = "user-reporting.view-all"
SCOPE_PERMISSIONS = {
    "user-reporting.view-pmsc": ["PM", "SC"],
    "user-reporting.view-bccm": ["BCCM"],
}


# The group keys a viewer may see, or None for every user
def report_scope(access):
    if has_permission(access, VIEW_ALL_USERS):
        return None
    keys = []
    for permission, groups in SCOPE_PERMISSIONS.items():
        if has_permission(access, permission):
            keys += [key for key in groups if key not in keys]
    return keys


# Groups in the viewer's scope (all of them for None), in REPORT_GROUPS order
def scope_groups(scope):
    return [group for group in REPORT_GROUPS if scope is None or group["key"] in scope]


# Activity-report groups in the viewer's scope
def activity_groups(scope):
    return [group for group in scope_groups(scope) if group["key"] in ACTIVITY_GROUPS]


# Roles counted in the activity reports for the given groups
def activity_roles(*keys):
    return [role for group in REPORT_GROUPS if group["key"] in keys
            for role in group.get("activity_roles", group["roles"])]


# Roles whose users a viewer may see (None = every user)
def scope_roles(scope):
    return None if scope is None else group_roles(*scope)


def public_groups(groups):
    return [{"key": group["key"], "label": group["label"]} for group in groups]


# Roles of the given groups
def group_roles(*keys):
    return [role for group in REPORT_GROUPS if group["key"] in keys for role in group["roles"]]


# Every role that belongs to a group (anything else counts as "Other")
def grouped_roles():
    return group_roles(*[group["key"] for group in REPORT_GROUPS])


# SQL condition for a report filter on a role column, starting at parameter $n,
# limited to the viewer's scope (see report_scope). activity=True uses the
# activity-report groups and roles.
#   "all"      -> every role the viewer may see (every user for view-all user lists)
#   "other"    -> roles in no group (view-all only)
#   group key  -> that group's roles ("PM", "SC", "RAC", "BCCM")
#   role name  -> only that role
# Returns (sql, params). Raises PermissionDenied for a value outside the scope.
def report_filter(value, column, n, scope, activity=False):
    keys = [group["key"] for group in (activity_groups(scope) if activity else scope_groups(scope))]
    roles_of = activity_roles if activity else group_roles
    if value == "all":
        if scope is None and not activity:
            return "TRUE", []
        return f"{column} = ANY(${n}::text[])", [roles_of(*keys)]
    if value == "other":
        if scope is not None:
            raise PermissionDenied()
        return f"({column} IS NULL OR NOT ({column} = ANY(${n}::text[])))", [grouped_roles()]
    if any(group["key"] == value for group in REPORT_GROUPS):
        if value not in keys:
            raise PermissionDenied()
        return f"{column} = ANY(${n}::text[])", [roles_of(value)]
    if scope is not None and value not in roles_of(*keys):
        raise PermissionDenied()
    return f"{column} = ${n}", [value]


# Report group of a role in the activity reports (None if in no activity group)
def activity_group_of(role):
    for group in REPORT_GROUPS:
        if group["key"] in ACTIVITY_GROUPS and role in group.get("activity_roles", group["roles"]):
            return group["key"]
    return None


#Number of user per department (the groups in the viewer's scope)
async def count_registered_user(scope=None):
    roles = scope_roles(scope)
    try:
        async with get_async_db("r") as conn:
            role_rows = await conn.fetch(
                """
                SELECT user_role, COUNT(DISTINCT username) AS users
                FROM risk_user_table
                WHERE access <> 'Developer'
                AND is_active
                GROUP BY user_role
                """
            )
            row = await conn.fetchrow(
                """
                SELECT
                    (
                        SELECT COUNT(DISTINCT ult.username)
                        FROM user_login_track ult
                        JOIN risk_user_table rut
                            ON ult.username = rut.username
                        WHERE rut.access <> 'Developer'
                        AND rut.is_active
                        AND ($1::text[] IS NULL OR rut.user_role = ANY($1::text[]))
                    ) AS user_login,
                    (SELECT COUNT(DISTINCT name) FROM pm_members) AS pm_members_count,
                    (SELECT COUNT(DISTINCT name) FROM sc_members) AS sc_members_count
                """,
                roles
            )

            per_role = {r["user_role"]: r["users"] for r in role_rows}
            in_scope = scope_groups(scope)
            groups = [
                {
                    "key": group["key"],
                    "label": group["label"],
                    "count": sum(per_role.get(role, 0) for role in group["roles"]),
                }
                for group in in_scope
            ]
            counts = {group["key"]: group["count"] for group in groups}
            # every user for view-all, otherwise the users of the viewer's groups
            total = sum(per_role.values()) if scope is None else sum(counts.values())
            # A viewer who sees one group only (e.g. BCCM) gets that group by role,
            # so the summary is not a single slice; each key is a role name, which
            # the user list (/getUserperDepartment/) accepts within the scope.
            if scope is not None and len(in_scope) == 1:
                groups = [
                    {"key": role, "label": role, "count": per_role.get(role, 0)}
                    for role in in_scope[0]["roles"]
                ]

            return {
                "total": total,
                # one entry per department, in REPORT_GROUPS order
                "groups": groups,
                # users whose role is in no department (e.g. Admin); view-all only
                "other": total - sum(counts.values()) if scope is None else None,
                # kept for the "registered vs not registered" chart
                "pm_user": counts.get("PM", 0),
                "sc_user": counts.get("SC", 0),
                "rac_user": counts.get("RAC", 0),
                "user_login": row["user_login"],
                "pm_expected_user": row["pm_members_count"],
                "sc_expected_user": row["sc_members_count"]
            }
    except Exception as e:
        return {"success": False, "message": str(e)}
    

#Get Total Risk PM Risk + SC Risk, Issues and Lesson Learnt
# viewable: risk types the viewer may see ("PM", "SC", "BCCM"); the total counts only those
async def get_Risk_LL_Issues(viewable=("PM", "SC", "BCCM")):
    try:
        async with get_async_db("r") as conn:
            row = await conn.fetchrow(
                """
                SELECT
                -- Risks
                (SELECT COUNT(DISTINCT risk_id) FROM sc_risk_table) AS sc_risk,
                (SELECT COUNT(DISTINCT risk_id) FROM pm_risk_table) AS pm_risk,
                (SELECT COUNT(DISTINCT risk_id) FROM bccm_risk_table) AS bccm_risk,
                (
                    (SELECT COUNT(DISTINCT risk_id) FROM sc_risk_table) +
                    (SELECT COUNT(DISTINCT risk_id) FROM pm_risk_table) + 
                    (SELECT COUNT(DISTINCT risk_id) FROM bccm_risk_table)
                ) AS total_risk,

                -- Lesson Learned
                (SELECT COUNT(DISTINCT ll_id) FROM lesson_learn) AS total_ll,

                -- Issues
                (SELECT COUNT(DISTINCT issue_id) FROM pm_issues) AS total_issues;
                """
            )
            totals = {"PM": row["pm_risk"], "SC": row["sc_risk"], "BCCM": row["bccm_risk"]}
            return {
                "total_risk": sum(count for key, count in totals.items() if key in viewable),
                "total_pm_risk": row["pm_risk"],
                "total_sc_risk": row["sc_risk"],
                "total_bccm_risk": row["bccm_risk"],
                "total_pm_issues": row["total_issues"],
                "total_pm_ll": row["total_ll"],
            }
    except Exception as e:
        return {"success": False, "message": str(e)}


#Get Year to Date (YTD) of User Activity: active users per activity group in scope
async def get_ytd_User_Activity(scope=None):
    groups = activity_groups(scope)
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
                """
                SELECT rut.user_role, COUNT(DISTINCT hat.username) AS users
                FROM history_addinfo_table hat
                JOIN risk_user_table rut
                    ON hat.username = rut.username
                WHERE rut.access <> 'Developer'
                AND rut.user_role = ANY($1::text[])
                GROUP BY rut.user_role
                """,
                activity_roles(*[group["key"] for group in groups])
            )
            per_role = {row["user_role"]: row["users"] for row in rows}
            counts = [
                {**group, "count": sum(per_role.get(role, 0) for role in activity_roles(group["key"]))}
                for group in public_groups(groups)
            ]
            by_key = {group["key"]: group["count"] for group in counts}
            return {
                "groups": counts,
                "pm_activity": by_key.get("PM", 0),
                "sc_activity": by_key.get("SC", 0),
            }
    except Exception as e:
        return {"success": False, "message": str(e)}


#Get User Activity Monthly: active users per month for each activity group in scope
async def get_User_Activity_monthly(scope=None):
    groups = activity_groups(scope)
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
                """
                SELECT
                    DATE_TRUNC('month', hat.timestamp) AS month_value,
                    rut.user_role,
                    COUNT(DISTINCT hat.username) AS users
                FROM history_addinfo_table hat
                JOIN risk_user_table rut
                    ON hat.username = rut.username
                WHERE rut.user_role = ANY($1::text[])
                AND rut.access <> 'Developer'
                GROUP BY month_value, rut.user_role
                ORDER BY month_value
                """,
                activity_roles(*[group["key"] for group in groups])
            )

            months = {}
            for row in rows:
                dt: datetime = row["month_value"]   # this is a datetime object
                counts = months.setdefault(dt.strftime("%Y-%m"), {group["key"]: 0 for group in groups})
                key = activity_group_of(row["user_role"])
                if key in counts:
                    counts[key] += row["users"]

            result = [
                {
                    "month": month,
                    "counts": counts,
                    "pm_activity": counts.get("PM", 0),
                    "sc_activity": counts.get("SC", 0),
                }
                for month, counts in months.items()
            ]

            # series: one line per group, in this order
            return {"success": True, "data": result, "series": public_groups(groups)}

    except Exception as e:
        return {"success": False, "message": str(e)}


#Get Proposal Registered Monthly
async def get_proposal_created_monthly():
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
                """
                SELECT
                    DATE_TRUNC('month', spt.created_at) AS month_value,
                    COUNT(DISTINCT CASE 
                        WHEN spt.status = 'Draft' THEN spt.proposal_id 
                    END) AS draft_proposal,
                    COUNT(DISTINCT CASE 
                        WHEN spt.status = 'Complete' THEN spt.proposal_id 
                    END) AS complete_proposal
                FROM sc_proposal_table spt 
                GROUP BY month_value
                ORDER BY month_value;
                """
            )

            result = []

            for row in rows:
                dt: datetime = row["month_value"]   # this is a datetime object

                result.append({
                    "month": dt.strftime("%Y-%m"),
                    "draft_proposal": row["draft_proposal"],
                    "complete_proposal": row["complete_proposal"],
                })

            return {"success": True, "data": result}

    except Exception as e:
        return {"success": False, "message": str(e)}
   

# Get Popular Keywords
async def get_top10_Keywords():
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
                """
                SELECT
                    LOWER(TRIM(k.keyword)) AS keyword,
                    COUNT(*) AS total_count
                FROM (
                    SELECT DISTINCT question_id, unnest(string_to_array(keyword, ',')) AS keyword
                    FROM history_table
                ) AS k
                WHERE k.keyword <> ''  -- ignore empty keywords
                GROUP BY LOWER(TRIM(k.keyword))
                ORDER BY total_count DESC
                LIMIT 10
                """
            )
            
            # Convert result to list of dicts
            return [
                {"keyword": row["keyword"], "count": row["total_count"]}
                for row in rows
            ]
        
    except Exception as e:
        return {"success": False, "message": str(e)}


#get User per department
# user_role: "all" (every user, as counted on the dashboard), "other",
# a group key from REPORT_GROUPS, or a role name
async def get_user_per_department(user_role: str, scope=None):
    condition, params = report_filter(user_role, "user_role", 1, scope)
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
                f"""
                SELECT id, username, user_role, name, email, staff_id, division
                FROM risk_user_table
                WHERE {condition}
                AND access <> 'Developer'
                AND is_active
                """,
                *params
            )
            result = []

            for row in rows:
                row = dict(row)

                for field in ["name", "email", "staff_id"]:
                    try:
                        if row.get(field):
                            row[field] = decrypt(row[field])
                    except InvalidToken:
                        pass

                result.append(row)

            return result

    except Exception as e:
        return {"success": False, "message": str(e)}


#get activity per user per month
# user_role: "all" (the activity groups in scope), a group key, or a role name
async def get_activity_per_user(user_role: str, scope=None):
    condition, params = report_filter(user_role, "rut.user_role", 1, scope, activity=True)
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
                f"""
                SELECT
                    rut.username,
                    rut.name,
                    rut.email,
                    rut.user_role,
                    COUNT(DISTINCT hat.question_id) AS activity_count
                FROM history_addinfo_table hat
                JOIN risk_user_table rut
                    ON hat.username = rut.username
                WHERE {condition}
                AND rut.access <> 'Developer'
                GROUP BY
                    rut.username,
                    rut.name,
                    rut.email,
                    rut.user_role
                ORDER BY activity_count DESC;
                """,
                *params
            )

            result = []  # final list of dicts

            for row in rows:
                row = dict(row)  # ✅ convert immutable Record → mutable dict

                # Decrypt safely
                for field in ["name", "email"]:
                    try:
                        if row.get(field):
                            row[field] = decrypt(row[field])
                    except InvalidToken:
                        pass

                result.append(row)

            return result

    except Exception as e:
        return {"success": False, "message": str(e)}


#get activity per user per month
async def get_activity_per_month_detail(
    user_role: str,
    month: str,  # format: YYYY-MM (e.g. "2025-10")
    scope=None,
):
    condition, role_params = report_filter(user_role, "rut.user_role", 3, scope, activity=True)
    try:
        # Parse month
        start_date = datetime.strptime(month, "%Y-%m")
        end_date = start_date + relativedelta(months=1)

        async with get_async_db("r") as conn:
            base_query = f"""
                SELECT
                    DATE_TRUNC('month', hat.timestamp) AS month_value,
                    rut.username,
                    rut.name,
                    rut.email,
                    rut.user_role,
                    COUNT(DISTINCT hat.question_id) AS activity_count
                FROM history_addinfo_table hat
                JOIN risk_user_table rut
                    ON hat.username = rut.username
                WHERE
                    {condition}
                    AND rut."access" <> 'Developer'
                    AND hat.timestamp >= $1
                    AND hat.timestamp < $2
            """

            params = [start_date, end_date, *role_params]

            base_query += """
                GROUP BY
                    month_value,
                    rut.username,
                    rut.name,
                    rut.email,
                    rut.user_role
                ORDER BY activity_count DESC
            """

            rows = await conn.fetch(base_query, *params)

            result = []
            for row in rows:
                row = dict(row)

                # Decrypt fields safely
                for field in ["name", "email"]:
                    try:
                        if row.get(field):
                            row[field] = decrypt(
                                row[field])
                    except InvalidToken:
                        pass

                row["group"] = activity_group_of(row["user_role"])
                result.append(row)

            return {
                "success": True,
                "data": result,
                "month": month,
                # the activity groups in scope, to show one list per group
                "groups": public_groups(activity_groups(scope)),
            }

    except Exception as e:
        return {"success": False, "message": str(e)}


#get proposal list per status
async def get_proposal_list_per_status(status: str):
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
            """
            SELECT
                spt.proposal_id,
                spt.customer,
                spt.proposal_title,
                spt.status,
                spt.created_by,
                spt.updated_at,
                rut.name
            FROM sc_proposal_table spt
            JOIN risk_user_table rut 
            ON spt.created_by = rut.username
            WHERE spt.status = $1
            """, status
            )
            result = []  # final list of dicts

            for row in rows:
                row = dict(row)  # ✅ convert immutable Record → mutable dict

                # Decrypt safely
                for field in ["name", "email"]:
                    try:
                        if row.get(field):
                            row[field] = decrypt(row[field])
                    except InvalidToken:
                        pass

                result.append(row)

            return result

    except Exception as e:
        return {"success": False, "message": str(e)}


#get proposal list per month
async def get_proposal_per_month(
    status: str,
    month: str  # format: YYYY-MM (e.g. "2025-10")
):
    try:
        # Parse month
        start_date = datetime.strptime(month, "%Y-%m")
        end_date = start_date + relativedelta(months=1)

        async with get_async_db("r") as conn:
            base_query = """
                SELECT
                    DATE_TRUNC('month', spt.created_at) AS month_created,
                    spt.proposal_id,
                    spt.customer,
                    spt.proposal_title,
                    spt.status,
                    spt.created_by,
                    spt.updated_at,
                    rut.name
                FROM sc_proposal_table spt
                JOIN risk_user_table rut 
                ON spt.created_by = rut.username
                WHERE spt.created_at >= $1
                AND spt.created_at < $2
            """

            params = [start_date, end_date]

            if status != "all":
                base_query += " AND spt.status = $3"
                params.append(status)
            
            rows = await conn.fetch(base_query, *params)

            result = []
            for row in rows:
                row = dict(row)

                # Decrypt fields safely
                for field in ["name", "email"]:
                    try:
                        if row.get(field):
                            row[field] = decrypt(
                                row[field])
                    except InvalidToken:
                        pass

                result.append(row)

            return {
                "success": True,
                "data": result,
                "month": month
            }

    except Exception as e:
        return {"success": False, "message": str(e)}


async def list_risk():
    try:
        async with get_async_db("r") as conn:
            sc_risk = await conn.fetch(
                """
                SELECT 
                    srt.customer,
                    srt.project_name,
                    srt.vertical,
                    srt.sfdc_id,
                    srt.project_description,
                    srt.product_service_offering,
                    srt.risk_category,
                    srt.risk_event,
                    srt.root_cause,
                    srt.risk_impact,
                    srt.risk_category,
                    srt.likelihood,
                    srt.likelihood_justification,
                    srt.impact,
                    srt.impact_justification,
                    srt.risk_rating,
                    srt.key_mitigation,
                    srt.residual_risk_rating,
                    srt.control_owner
                FROM sc_risk_table srt
                ORDER BY srt."timestamp" ASC
                """
            )

            pm_risk = await conn.fetch(
                """
                SELECT 
                    prt.customer_name,
                    prt.project_name,
                    prt.opportunity_id,
                    prt.project_vertical ,
                    prt.project_type ,
                    prt.risk_category,
                    prt.specific_risk,
                    prt.risk_event,
                    prt.risk_root_cause,
                    prt.risk_impact,
                    prt.likelihood_level,
                    prt.likelihood_justification,
                    prt.impact_level,
                    prt.impact_justification,
                    prt.risk_rating,
                    prt.risk_mitigation_plan ,
                    prt.risk_mitigation_control_owner_group 
                FROM pm_risk_table prt 
                ORDER BY prt."timestamp" ASC
                """
            )

            bccm_risk = await conn.fetch(
                """
                SELECT
                    risk_id,
                    customer_name,
                    project_name,
                    vertical,
                    sfdc_id,
                    project_description,
                    product_service_offering,
                    risk_category,
                    risk_description,
                    risk_event,
                    root_cause,
                    risk_impact,
                    likelihood_level,
                    likelihood_justification,
                    impact_level,
                    impact_justification,
                    risk_rating,
                    key_mitigation_plan,
                    residual_risk_rating,
                    control_owner,
                    paper_type
                FROM bccm_risk_table
                ORDER BY created_at ASC
                """
            )

            return {
                "success": True,
                "total_scrisk": len(sc_risk),   # ✅ number of rows
                "data_scrisk": sc_risk,
                "total_pmrisk": len(pm_risk),   # ✅ number of rows
                "data_pmrisk": pm_risk,
                "total_bccmrisk": len(bccm_risk),
                "data_bccmrisk": bccm_risk
            }

    except Exception as e:
        return {"success": False, "message": str(e)}

# Generate Unique PM Risk ID
async def generate_pm_risk_id(conn, reserved_ids=None):
    date_str = datetime.now().strftime("%y%m%d")
    reserved_ids = reserved_ids if reserved_ids is not None else set()

    while True:
        random_code = ''.join(
            random.choices(string.ascii_uppercase + string.digits, k=4)
        )

        risk_id = f"QR-PM{random_code}-{date_str}"

        existing_id = await conn.fetchval(
            """
            SELECT EXISTS (
                SELECT 1
                FROM public.pm_risk_table
                WHERE risk_id = $1
            )
            """,
            risk_id
        )

        if not existing_id and risk_id not in reserved_ids:
            return risk_id

# Register Multiple PM Risks
async def register_bulk_pm_risks(risks):

    query = """
        INSERT INTO public.pm_risk_table (
            risk_id,
            customer_name,
            project_name,
            opportunity_id,
            project_vertical,
            project_type,
            risk_category,
            specific_risk,
            risk_event,
            risk_root_cause,
            risk_impact,
            likelihood_level,
            likelihood_justification,
            impact_level,
            impact_justification,
            risk_rating,
            risk_mitigation_plan,
            risk_mitigation_control_owner_group
        )
        VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9, $10,
            $11, $12, $13, $14, $15,
            $16, $17, $18
        )
    """

    try:
        async with get_async_db("rw") as conn:
            async with conn.transaction():

                records = []
                reserved_ids = set()

                for risk in risks:

                    # Generate unique ID for each PM risk
                    risk_id = await generate_pm_risk_id(
                        conn, reserved_ids
                    )

                    reserved_ids.add(risk_id)

                    records.append((
                        risk_id,
                        risk.customer_name,
                        risk.project_name,
                        risk.opportunity_id,
                        risk.project_vertical,
                        risk.project_type,
                        risk.risk_category,
                        risk.specific_risk,
                        risk.risk_event,
                        risk.risk_root_cause,
                        risk.risk_impact,
                        risk.likelihood_level,
                        risk.likelihood_justification,
                        risk.impact_level,
                        risk.impact_justification,
                        risk.risk_rating,
                        risk.risk_mitigation_plan,
                        risk.risk_mitigation_control_owner_group
                    ))

                await conn.executemany(query, records)

        return {
            "success": True,
            "inserted": len(risks),
            "message": f"{len(risks)} PM risks registered successfully."
        }

    except Exception as e:
        return {
            "success": False,
            "message": str(e)
        }

# Generate Unique SC Risk ID
async def generate_sc_risk_id(conn, reserved_ids=None):
    date_str = datetime.now().strftime("%y%m%d")
    reserved_ids = reserved_ids if reserved_ids is not None else set()

    while True:
        random_code = ''.join(
            random.choices(string.ascii_uppercase + string.digits, k=4)
        )

        risk_id = f"QR-SC{random_code}-{date_str}"

        existing_id = await conn.fetchval(
            """
            SELECT EXISTS (
                SELECT 1
                FROM public.sc_risk_table
                WHERE risk_id = $1
            )
            """,
            risk_id
        )

        if not existing_id and risk_id not in reserved_ids:
            return risk_id

# Register Multiple SC Risks
async def register_bulk_sc_risks(risks):
    query = """
        INSERT INTO public.sc_risk_table (
            risk_id,
            customer,
            project_name,
            vertical,
            project_description,
            product_service_offering,
            sfdc_id,
            risk_category,
            risk_event,
            root_cause,
            risk_impact,
            likelihood,
            likelihood_justification,
            impact,
            impact_justification,
            risk_rating,
            key_mitigation,
            residual_risk_rating,
            control_owner
        )
        VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9, $10,
            $11, $12, $13, $14, $15,
            $16, $17, $18, $19
        )
    """

    try:
        async with get_async_db("rw") as conn:
            async with conn.transaction():

                records = []
                reserved_ids = set()

                for risk in risks:
                    risk_id = await generate_sc_risk_id(
                        conn, reserved_ids
                    )
                    reserved_ids.add(risk_id)

                    records.append((
                        risk_id,
                        risk.customer,
                        risk.project_name,
                        risk.project_vertical,
                        risk.project_description,
                        risk.product_service_offering,
                        risk.sfdc_id,
                        risk.risk_category,
                        risk.risk_event,
                        risk.root_cause,
                        risk.risk_impact,
                        risk.likelihood,
                        risk.likelihood_justification,
                        risk.impact,
                        risk.impact_justification,
                        risk.risk_rating,
                        risk.key_mitigation,
                        risk.residual_risk_rating,
                        risk.control_owner
                    ))

                await conn.executemany(query, records)

        return {
            "success": True,
            "inserted": len(risks),
            "message": f"{len(risks)} SC risks registered successfully."
        }

    except Exception as e:
        return {
            "success": False,
            "message": str(e)
        }

# Register Multiple BCCM Risks
# risk_id is left out: the trg_generate_bccm_risk_id trigger creates it.
async def register_bulk_bccm_risks(risks):
    query = """
        INSERT INTO public.bccm_risk_table (
            customer_name,
            project_name,
            vertical,
            sfdc_id,
            project_description,
            product_service_offering,
            paper_type,
            risk_category,
            risk_event,
            root_cause,
            risk_impact,
            likelihood_level,
            likelihood_justification,
            impact_level,
            impact_justification,
            risk_rating,
            key_mitigation_plan,
            residual_risk_rating,
            control_owner
        )
        VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9, $10,
            $11, $12, $13, $14, $15,
            $16, $17, $18, $19
        )
    """

    try:
        async with get_async_db("rw") as conn:
            async with conn.transaction():

                records = []

                for risk in risks:
                    records.append((
                        risk.customer_name,
                        risk.project_name,
                        risk.project_vertical,
                        risk.sfdc_id,
                        risk.project_description,
                        risk.product_service_offering,
                        risk.paper_type,
                        risk.risk_category,
                        risk.risk_event,
                        risk.risk_root_cause if hasattr(risk, "risk_root_cause") else risk.root_cause,
                        risk.risk_impact,
                        risk.likelihood_level,
                        risk.likelihood_justification,
                        risk.impact_level,
                        risk.impact_justification,
                        risk.risk_rating,
                        risk.key_mitigation_plan,
                        risk.residual_risk_rating,
                        risk.control_owner
                    ))

                await conn.executemany(query, records)

        return {
            "success": True,
            "inserted": len(risks),
            "message": f"{len(risks)} BCCM risks registered successfully."
        }

    except Exception as e:
        return {
            "success": False,
            "message": str(e)
        }

#get User Login Track
async def get_user_login_track(scope=None):
    try:
        async with get_async_db("r") as conn:
            rows = await conn.fetch(
            """
            SELECT
                ult.id,
                ult.username,
                ult.email,
                rut.name,
                rut.user_role,
                ult.login_time
            FROM user_login_track ult 
            LEFT JOIN risk_user_table rut
                ON ult.username = rut.username
            WHERE rut."access" <> 'Developer'
            AND ($1::text[] IS NULL OR rut.user_role = ANY($1::text[]))
            ORDER BY ult.login_time ASC;
            """,
            scope_roles(scope)
            )

            result = []  # final list of dicts

            for row in rows:
                row = dict(row)  # ✅ convert immutable Record → mutable dict

                # Decrypt safely
                for field in ["name"]:
                    try:
                        if row.get(field):
                            row[field] = decrypt(row[field])
                    except InvalidToken:
                        pass

                # ✅ Format login_time
                if row.get("login_time"):
                    row["login_time"] = row["login_time"].strftime("%Y-%m-%d %H:%M:%S")

                result.append(row)

            return result

    except Exception as e:
        return {"success": False, "message": str(e)}


#get lesson learn list
async def list_lesson_learn():
    try:
        async with get_async_db("r") as conn:
            lesson_learn = await conn.fetch(
                """
                SELECT 
                    ll.customer_name,
                    ll.project_name,
                    ll.sfdc_opportunity_id,
                    ll.sfdc_segment,
                    ll.category,
                    ll.challenge,
                    ll.resolution,
                    ll.lesson_learned,
                    ll.stakeholder_pic
                FROM lesson_learn ll 
                """
            )

            return {
                "success": True,
                "total_lessonlearn": len(lesson_learn),   # ✅ number of rows
                "data_lessonlearn": lesson_learn,
            }
        
    except Exception as e:
        return {"success": False, "message": str(e)}


#get list Issues
async def list_Issues():
    try:
        async with get_async_db("r") as conn:
            issues = await conn.fetch(
                """
                SELECT 
                    pi2.project_type,
                    pi2.project_complexity,
                    pi2.issue_description,
                    pi2.issue_reason,
                    pi2.issue_owner,
                    pi2.issue_action_plan,
                    pi2.issue_impacted_deliverables_milestone,
                    pi2.issue_resolution 
                FROM pm_issues pi2
                """
            )

            return {
                "success": True,
                "total_issues": len(issues),   # ✅ number of rows
                "data_issues": issues,
            }

    except Exception as e:
        return {"success": False, "message": str(e)}


#get list Non Register and Registered Member
# department: "PM" or "SC" (the departments with a member list), in the viewer's scope
async def get_registered_non_registered(department: str, type: str, scope=None):
    if department not in ("PM", "SC") or (scope is not None and department not in scope):
        raise PermissionDenied()
    try:
        async with get_async_db("r") as conn:
            # 1. Resolve table + role filter dynamically
            member_table = "pm_members" if department == "PM" else "sc_members"
            department_roles = group_roles("PM" if department == "PM" else "SC")
            # 2. Get member list
            member_rows = await conn.fetch(
                f"""
                SELECT name
                FROM {member_table};
                """
            )
            # Keep both original + normalized
            members = [
                {
                    "original": row["name"],
                    "normalized": row["name"].strip().lower()
                }
                for row in member_rows if row["name"]
            ]
            # 3. Get risk users
            risk_rows = await conn.fetch(
                """
                SELECT name
                FROM risk_user_table
                WHERE access = 'User' AND is_active AND user_role = ANY($1::text[]);
                """,
                department_roles
            )
            # 4. Decrypt + normalize
            risk_name_set = set()
            for row in risk_rows:
                try:
                    if row["name"]:
                        decrypted = decrypt(row["name"])
                        risk_name_set.add(decrypted.strip().lower())
                except InvalidToken:
                    continue
            # 5. Compare + build FE-friendly result
            registered = []
            non_registered = []
            for member in members:
                item = {
                    "name": member["original"],   # ✅ display name
                    "is_registered": member["normalized"] in risk_name_set
                }
                if item["is_registered"]:
                    registered.append(item)
                else:
                    non_registered.append(item)
            # 6. Return based on type
            if type == "registered":
                data = registered
            elif type == "non_registered":
                data = non_registered
            else:
                return {
                    "success": False,
                    "message": "Invalid type. Use 'registered' or 'non_registered'"
                }
            return {
                "success": True,
                "type": type,
                "count": len(data),
                "data": data
            }
        
    except Exception as e:
        return {"success": False, "message": str(e)}
    
    