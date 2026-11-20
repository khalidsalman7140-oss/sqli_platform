"""Safe local SQLite demonstration. Detection is NOT the primary SQLi defense."""
import sqlite3

def search_name(connection, user_input):
    # SQL structure is fixed; input is passed as data, never concatenated.
    return connection.execute('SELECT name FROM products WHERE name = ?', (user_input,)).fetchall()

if __name__=='__main__':
    conn=sqlite3.connect(':memory:');conn.execute('CREATE TABLE products (name TEXT)')
    conn.executemany('INSERT INTO products(name) VALUES (?)',[('wireless headphones',),('book',)])
    assert search_name(conn,'wireless headphones')==[('wireless headphones',)]
    assert search_name(conn,"' OR 1=1 --")==[]
    assert conn.execute('SELECT count(*) FROM products').fetchone()[0]==2
    print('Parameterized-query demonstration passed; attack-like text stayed data.')
