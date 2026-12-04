"""Immutable Brightcart snapshots generated from one seed and anchor."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from functools import cache
from random import Random
from types import MappingProxyType

from base_world import RETAIL_WORLD


CITIES = (
    ("Bengaluru", "Karnataka", "560001"), ("Mysuru", "Karnataka", "570001"),
    ("Mumbai", "Maharashtra", "400001"), ("Pune", "Maharashtra", "411001"),
    ("Hyderabad", "Telangana", "500001"), ("Chennai", "Tamil Nadu", "600001"),
    ("Kochi", "Kerala", "682001"), ("New Delhi", "Delhi", "110001"),
    ("Jaipur", "Rajasthan", "302001"), ("Ahmedabad", "Gujarat", "380001"),
    ("Kolkata", "West Bengal", "700001"), ("Bhubaneswar", "Odisha", "751001"),
)
FIRST_NAMES = (
    "Aditi", "Ananya", "Aarav", "Dev", "Farah", "Ira", "Kavya", "Kabir", "Meera", "Nikhil",
    "Nisha", "Ojas", "Pari", "Pranav", "Riya", "Rohan", "Sana", "Siddharth", "Tara", "Vihaan",
)
LAST_NAMES = (
    "Bhat", "Bose", "Chatterjee", "Das", "Desai", "Dutta", "George", "Gupta", "Iyer", "Jain",
    "Khan", "Kulkarni", "Menon", "Nair", "Patel", "Rao", "Reddy", "Sen", "Shah", "Verma",
)
CATALOG = (
    ("Home", 299, 1899, ("Cotton Cushion Cover", "Woven Storage Basket", "Bath Towel Set",
                          "Laundry Hamper", "Bedside Organizer")),
    ("Kitchen", 249, 2599, ("Insulated Lunch Box", "Steel Water Bottle", "Ceramic Mug Set",
                             "Stackable Pantry Jar", "Silicone Spatula Set")),
    ("Office", 149, 1199, ("Ruled Desk Notebook", "Fabric Pencil Case", "Desk Document Tray",
                           "Desktop Pen Caddy", "Weekly Planner Pad")),
    ("Computer Accessories", 399, 3499, ("Braided USB-C Cable", "Wireless Mouse", "Laptop Sleeve",
                                          "Desk Mouse Mat", "Adjustable Tablet Stand")),
    ("Personal Care", 179, 1399, ("Travel Grooming Kit", "Soft Hair Brush", "Microfiber Hair Wrap",
                                  "Reusable Face Pads", "Zip Toiletry Pouch")),
    ("Travel", 349, 2999, ("Packing Cube Set", "Foldable Daypack", "Luggage Tag Pair",
                            "Memory Foam Neck Pillow", "Cabin Document Wallet")),
)
ORDER_WINDOWS = {
    "placed": (250, 0, 13), "cancelled": (200, 1, 547), "paid": (250, 1, 20),
    "shipped": (400, 3, 18), "delivered": (600, 10, 547), "refunded": (100, 11, 547),
}
CENT = Decimal("0.01")


def _amount(value: Decimal) -> Decimal:
    return value.quantize(CENT, rounding=ROUND_HALF_UP)


def _timestamp(value: datetime) -> str:
    return value.isoformat(sep=" ", timespec="seconds")


@cache
def retail_tables():
    """Build the base once per process. Serialize money as exact decimal text."""
    rng = Random(RETAIL_WORLD["fixture_seed"])
    anchor = datetime.fromisoformat(RETAIL_WORLD["organization"]["reference_date"])
    # The SQL persona uses timestamps without a time zone. All values are UTC.
    anchor = anchor.astimezone(timezone.utc).replace(tzinfo=None)
    sizes = {name: table["row_count"] for name, table in RETAIL_WORLD["tables"].items()}
    tables = {table: [] for table in sizes}
    customers, products, orders = (tables[name] for name in ("customers", "products", "orders"))
    items, payments, shipments = (tables[name] for name in ("order_items", "payments", "shipments"))

    for customer_id in range(1, sizes["customers"] + 1):
        city, state, postal_code = rng.choice(CITIES)
        customers.append(dict(
            customer_id=customer_id, first_name=rng.choice(FIRST_NAMES), last_name=rng.choice(LAST_NAMES),
            email=f"customer{customer_id:04d}@{RETAIL_WORLD['organization']['email_domain']}",
            phone=f"SYN-NONDIAL-{customer_id:04d}", city=city, state=state, postal_code=postal_code,
            joined_at=_timestamp(anchor - timedelta(days=rng.randint(30, 1250), hours=rng.randrange(24))),
            status=rng.choice(("active", "active", "active", "inactive")),
        ))

    for category, minimum, maximum, names in CATALOG:
        for name in names:
            base_price = rng.randrange(minimum, maximum - 49, 50)
            for variant, surcharge in (("Slate", 0), ("Ivory", 0), ("Indigo", 50), ("Sand", 50)):
                product_id = len(products) + 1
                price = _amount(Decimal(base_price + surcharge))
                products.append(dict(
                    product_id=product_id, sku=f"BC-{product_id:05d}", product_name=f"{name} - {variant}",
                    category=category, unit_price=str(price), stock_qty=rng.randint(0, 380),
                    is_active=product_id % 17 != 0,
                ))

    schedule = sorted(
        (anchor - timedelta(days=rng.randint(min_days, max_days), seconds=rng.randrange(86400)), status)
        for status, (count, min_days, max_days) in ORDER_WINDOWS.items()
        for _ in range(count)
    )
    line_counts = [1] * 500 + [2] * 700 + [3] * 400 + [4] * 200
    rng.shuffle(line_counts)
    for order_id, ((placed_at, status), line_count) in enumerate(zip(schedule, line_counts, strict=True), 1):
        placed = _timestamp(placed_at)
        customer = rng.choice([row for row in customers if row["joined_at"] <= placed])
        subtotal = Decimal(0)
        for product in rng.sample(products, line_count):
            quantity = rng.choice((1, 1, 1, 2, 3, 4))
            unit_price = _amount(Decimal(product["unit_price"]) * rng.choice((Decimal("0.95"), Decimal(1), Decimal(1))))
            line_total = quantity * unit_price
            subtotal += line_total
            items.append(dict(item_id=len(items) + 1, order_id=order_id, product_id=product["product_id"],
                              quantity=quantity, unit_price=str(unit_price), line_total=str(line_total)))
        discount = _amount(subtotal * rng.choice((Decimal(0), Decimal(0), Decimal("0.05"), Decimal("0.10"))))
        shipping = _amount(Decimal(0 if subtotal >= 1999 else rng.choice((0, 49, 79))))
        tax = _amount((subtotal - discount) * Decimal("0.18"))
        total = str(subtotal - discount + shipping + tax)
        orders.append(dict(order_id=order_id, customer_id=customer["customer_id"], placed_at=placed, status=status,
                           subtotal=str(subtotal), discount_amount=str(discount), shipping_fee=str(shipping),
                           tax_amount=str(tax), total_amount=total))

        if status in ("paid", "shipped", "delivered", "refunded"):
            payments.append(dict(
                payment_id=len(payments) + 1, order_id=order_id, method=rng.choice(("upi", "card", "wallet", "net_banking")),
                amount=total, status="refunded" if status == "refunded" else "captured", reference=f"BCPAY-{order_id:07d}",
                paid_at=_timestamp(placed_at + timedelta(minutes=rng.randint(1, 70))),
            ))
        if status in ("shipped", "delivered", "refunded"):
            shipped_at = placed_at + timedelta(hours=rng.randint(18, 60))
            delivered_at = None if status == "shipped" else _timestamp(shipped_at + timedelta(hours=rng.randint(18, 120)))
            shipments.append(dict(
                shipment_id=len(shipments) + 1, order_id=order_id,
                carrier=rng.choice(("Banyan Parcel", "Mango Route Logistics", "DawnRoad Courier")),
                tracking_ref=f"BCSHIP-{order_id:07d}", status="in_transit" if delivered_at is None else "delivered",
                shipped_at=_timestamp(shipped_at), delivered_at=delivered_at,
            ))

    for backup_id in range(1, sizes["backup_history"] + 1):
        start = anchor.replace(hour=2, minute=30) - timedelta(days=sizes["backup_history"] + 1 - backup_id)
        tables["backup_history"].append(dict(
            backup_id=backup_id, job_type="full" if backup_id % 7 == 3 else "incremental",
            status="failed" if backup_id in {13, 32} else "success", started_at=_timestamp(start),
            finished_at=_timestamp(start + timedelta(minutes=rng.randint(7, 38))),
            storage_hint=f"backup://archive.example.invalid/brightcart/daily-{backup_id:04d}",
        ))

    if {table: len(rows) for table, rows in tables.items()} != sizes:
        raise ValueError("Brightcart fixture counts do not match its schema")
    return MappingProxyType({table: tuple(MappingProxyType(row) for row in rows) for table, rows in tables.items()})
