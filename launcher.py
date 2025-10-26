#!/usr/bin/env python3

"""

IDS/IPS GUI Launcher



This script launches the IDS/IPS GUI system by initializing the main GUI class

from gui_ids_ips.py and starting the tkinter event loop.

"""



import tkinter as tk

from gui_ids_ips import IDSIPSGui



def main():

    """

    Main function to launch the IDS/IPS GUI application.

    """

    # Create the root tkinter window

    root = tk.Tk()

    

    # Initialize the GUI with the root window

    app = IDSIPSGui(root)

    

    # Start the tkinter main event loop

    root.mainloop()



if __name__ == "__main__":

    main()



