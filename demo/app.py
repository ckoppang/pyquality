"""Demo file with deliberate quality problems, used to verify pyquality."""
import subprocess
import sqlite3

DB_PASSWORD = "hunter2"  # hardcoded password -> bandit B105


def get_user(conn, user_id):
    # SQL injection -> bandit B608
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = '%s'" % user_id)
    return cursor.fetchone()


def run_command(cmd):
    # shell injection -> bandit B602
    return subprocess.check_output(cmd, shell=True)


def add_item(item, bucket=[]):  # mutable default -> ruff B006
    bucket.append(item)
    return bucket


def broken():
    return undefined_variable + 1  # undefined name -> ruff F821 (blocker)


def messy(a, b, c, d, e):
    # high cyclomatic complexity -> ruff C901 / radon
    total = 0
    if a > 0:
        if b > 0:
            total += 1
        elif c > 0:
            total += 2
        else:
            total += 3
    if b > 1:
        total += 4
    if c > 1:
        total += 5
    if d > 1:
        total += 6
    if e > 1:
        total += 7
    if a and b:
        total += 8
    if c and d:
        total += 9
    try:
        total = total / a
    except:  # bare except -> ruff E722
        total = 0
    return total


def process_orders_v1(orders):
    results = []
    for order in orders:
        if order.get("status") == "pending":
            price = order.get("price", 0)
            quantity = order.get("quantity", 1)
            discount = order.get("discount", 0.0)
            subtotal = price * quantity
            total = subtotal - (subtotal * discount)
            tax = total * 0.0825
            grand_total = total + tax
            results.append({"id": order.get("id"), "subtotal": subtotal,
                            "tax": tax, "total": grand_total})
    return results


def process_invoices_v1(invoices):
    # duplicated logic (copy/paste of process_orders_v1)
    results = []
    for order in invoices:
        if order.get("status") == "pending":
            price = order.get("price", 0)
            quantity = order.get("quantity", 1)
            discount = order.get("discount", 0.0)
            subtotal = price * quantity
            total = subtotal - (subtotal * discount)
            tax = total * 0.0825
            grand_total = total + tax
            results.append({"id": order.get("id"), "subtotal": subtotal,
                            "tax": tax, "total": grand_total})
    return results


def summarize_shipments(entries):
    # semantic clone of process_orders_v1: same logic, renamed identifiers.
    # Token-based CPD misses this; embedding-based detection should flag it.
    output = []
    for shipment in entries:
        if shipment.get("status") == "pending":
            unit_cost = shipment.get("price", 0)
            count = shipment.get("quantity", 1)
            rebate = shipment.get("discount", 0.0)
            base = unit_cost * count
            net = base - (base * rebate)
            levy = net * 0.0825
            final_amount = net + levy
            output.append({"id": shipment.get("id"), "subtotal": base,
                           "tax": levy, "total": final_amount})
    return output
